//! CLI adapter: arguments -> Invoke request -> output and exit status.
#[path = "cli/doctor.rs"]
mod doctor;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use vole::invoke::{InvokePath, invoke_owned_bytes};
use zeroize::{Zeroize, Zeroizing};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Help,
    Version,
    Validate,
    Run,
}

#[derive(PartialEq, Eq)]
struct Options {
    mode: Mode,
    data_dir: Option<PathBuf>,
    config_file: Option<PathBuf>,
    config_string: Option<Zeroizing<String>>,
    age_secret_key: Option<Zeroizing<String>>,
    external_controller: Option<Zeroizing<String>>,
    external_controller_tls: Option<Zeroizing<String>>,
    external_controller_unix: Option<Zeroizing<String>>,
    external_controller_routing_mark: Option<i64>,
    secret: Option<Zeroizing<String>>,
    http_config_files: Vec<PathBuf>,
    http_plugins_file: Option<PathBuf>,
    http_settings: HttpOptions,
    http_ca_file: Option<PathBuf>,
    dns_network_file: Option<PathBuf>,
    log_format: Option<&'static str>,
}

#[derive(Default, PartialEq, Eq)]
struct HttpOptions {
    mitm_enabled: Option<bool>,
    exclude_domains: Vec<String>,
    rewrite_enabled: Option<bool>,
}
impl HttpOptions {
    fn into_context(self) -> Option<Value> {
        let mut context = serde_json::Map::new();
        for (key, value) in [
            ("mitmEnabled", self.mitm_enabled),
            ("rewriteEnabled", self.rewrite_enabled),
        ] {
            if let Some(value) = value {
                context.insert(key.into(), Value::Bool(value));
            }
        }
        if !self.exclude_domains.is_empty() {
            context.insert("excludeDomains".into(), json!(self.exclude_domains));
        }
        (!context.is_empty()).then_some(Value::Object(context))
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl Options {
    fn parse(
        arguments: impl IntoIterator<Item = OsString>,
        data_dir: Option<OsString>,
        config_file: Option<OsString>,
    ) -> Result<Self, CliError> {
        let mut arguments = arguments.into_iter();
        let (mut version, mut validate) = (false, false);
        let mut data_dir = data_dir.map(PathBuf::from);
        let mut config_file = config_file.map(PathBuf::from);
        let mut config_string = None;
        let mut age_secret_key = None;
        let mut external_controller = None;
        let mut external_controller_tls = None;
        let mut external_controller_unix = None;
        let mut external_controller_routing_mark = None;
        let mut secret = None;
        let mut http_config_files = Vec::new();
        let mut http_plugins_file = None;
        let mut http_settings = HttpOptions::default();
        let mut http_ca_file = None;
        let mut dns_network_file = None;
        let mut log_format = None;
        while let Some(argument) = arguments.next() {
            let Some((flag, inline)) = flag_parts(&argument)? else {
                // Like Go flag, a positional argument or -- ends parsing.
                // The CLI defines no positional commands, so the remainder
                // supplies no business configuration or additional options.
                break;
            };
            match flag {
                b"h" | b"help" => {
                    return Ok(Self {
                        mode: Mode::Help,
                        data_dir,
                        config_file,
                        config_string,
                        age_secret_key,
                        external_controller,
                        external_controller_tls,
                        external_controller_unix,
                        external_controller_routing_mark,
                        secret,
                        http_config_files,
                        http_plugins_file,
                        http_settings,
                        http_ca_file,
                        dns_network_file,
                        log_format,
                    });
                }
                b"v" | b"t" => {
                    let value = inline.map_or(Ok(true), parse_bool)?;
                    if flag == b"v" {
                        version = value;
                    } else {
                        validate = value;
                    }
                }
                b"ext-ctl-routing-mark" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument(
                            "missing value for -ext-ctl-routing-mark",
                        ))?;
                    external_controller_routing_mark = Some(parse_go_int(&value)?);
                }
                b"config" | b"age-secret-key" | b"ext-ctl" | b"ext-ctl-tls" | b"ext-ctl-unix"
                | b"secret" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument(match flag {
                            b"config" => "missing value for -config",
                            b"age-secret-key" => "missing value for -age-secret-key",
                            b"ext-ctl" => "missing value for -ext-ctl",
                            b"ext-ctl-tls" => "missing value for -ext-ctl-tls",
                            b"ext-ctl-unix" => "missing value for -ext-ctl-unix",
                            _ => "missing value for -secret",
                        }))?;
                    let value = value.into_string().map(Zeroizing::new).map_err(|value| {
                        drop(Zeroizing::new(value.into_encoded_bytes()));
                        CliError::argument("text option requires UTF-8")
                    })?;
                    match flag {
                        b"config" => config_string = Some(value),
                        b"age-secret-key" => age_secret_key = Some(value),
                        b"ext-ctl" => external_controller = Some(value),
                        b"ext-ctl-tls" => external_controller_tls = Some(value),
                        b"ext-ctl-unix" => external_controller_unix = Some(value),
                        _ => secret = Some(value),
                    }
                    drop(Zeroizing::new(argument.into_encoded_bytes()));
                }
                b"http-mitm" | b"http-rewrite" => {
                    let value = Some(inline.map_or(Ok(true), parse_bool)?);
                    match flag {
                        b"http-mitm" => http_settings.mitm_enabled = value,
                        _ => http_settings.rewrite_enabled = value,
                    }
                }
                b"http-mitm-exclude" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument("missing value for -http-mitm-exclude"))?;
                    http_settings.exclude_domains.push(
                        value
                            .into_string()
                            .map_err(|_| CliError::argument("-http-mitm-exclude requires UTF-8"))?,
                    );
                }
                b"http-config" | b"http-ca" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument(if flag == b"http-ca" {
                            "missing value for -http-ca"
                        } else {
                            "missing value for -http-config"
                        }))?;
                    if flag == b"http-ca" {
                        http_ca_file = Some(PathBuf::from(value));
                    } else {
                        http_config_files.push(PathBuf::from(value));
                    }
                }
                b"http-plugins-file" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument("missing value for -http-plugins-file"))?;
                    if http_plugins_file.replace(PathBuf::from(value)).is_some() {
                        return Err(CliError::argument("duplicate -http-plugins-file"));
                    }
                }
                b"dns-network" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument("missing value for -dns-network"))?;
                    dns_network_file = Some(PathBuf::from(value));
                }
                b"log-format" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument("missing value for -log-format"))?;
                    let text = value
                        .into_string()
                        .map_err(|_| CliError::argument("-log-format requires UTF-8"))?;
                    log_format = Some(match text.to_ascii_lowercase().as_str() {
                        "text" => "text",
                        "json" => "json",
                        _ => {
                            return Err(CliError::argument(
                                "invalid -log-format value; expected text or json",
                            ));
                        }
                    });
                }
                b"d" | b"f" => {
                    let value = inline
                        .map(OsStr::to_owned)
                        .or_else(|| arguments.next())
                        .ok_or(CliError::argument(if flag == b"d" {
                            "missing value for -d"
                        } else {
                            "missing value for -f"
                        }))?;
                    if flag == b"d" {
                        data_dir = Some(PathBuf::from(value));
                    } else {
                        config_file = Some(PathBuf::from(value));
                    }
                }
                _ => return Err(CliError::argument("unknown option")),
            }
        }
        if http_plugins_file.is_some()
            && (!http_config_files.is_empty() || http_settings != HttpOptions::default())
        {
            return Err(CliError::argument(
                "-http-plugins-file conflicts with raw plugin and HTTP settings options",
            ));
        }
        Ok(Self {
            mode: if version {
                Mode::Version
            } else if validate {
                Mode::Validate
            } else {
                Mode::Run
            },
            data_dir,
            config_file,
            config_string,
            age_secret_key,
            external_controller,
            external_controller_tls,
            external_controller_unix,
            external_controller_routing_mark,
            secret,
            http_config_files,
            http_plugins_file,
            http_settings,
            http_ca_file,
            dns_network_file,
            log_format,
        })
    }
}

type ParsedFlag<'a> = (&'a [u8], Option<&'a OsStr>);

fn flag_parts(argument: &OsStr) -> Result<Option<ParsedFlag<'_>>, CliError> {
    let encoded = argument.as_encoded_bytes();
    if encoded.len() < 2 || encoded[0] != b'-' || encoded == b"--" {
        return Ok(None);
    }
    let offset = if encoded[1] == b'-' { 2 } else { 1 };
    let flag = &encoded[offset..];
    if flag.is_empty() || matches!(flag[0], b'-' | b'=') {
        return Err(CliError::argument("invalid option syntax"));
    }
    if let Some(equals) = flag.iter().position(|byte| *byte == b'=') {
        // '=' is a complete ASCII/UTF-8 character. Splitting this original
        // OsStr immediately after it preserves the platform encoded suffix,
        // including non-Unicode Unix bytes and Windows native characters.
        let value = unsafe { OsStr::from_encoded_bytes_unchecked(&flag[equals + 1..]) };
        Ok(Some((&flag[..equals], Some(value))))
    } else {
        Ok(Some((flag, None)))
    }
}

// Go flag.IntVar uses strconv.ParseInt(base=0, bitSize=strconv.IntSize).
fn parse_go_int(value: &OsStr) -> Result<i64, CliError> {
    let invalid = || CliError::argument("invalid integer option value");
    let mut digits = value.as_encoded_bytes();
    let negative = digits.first() == Some(&b'-');
    if matches!(digits.first(), Some(b'+' | b'-')) {
        digits = &digits[1..];
    }
    if digits.is_empty() {
        return Err(invalid());
    }
    let mut radix = 10_u64;
    let mut prefix = false;
    if digits.len() > 1 && digits[0] == b'0' {
        prefix = true;
        let offset = match digits[1] {
            b'x' | b'X' => {
                radix = 16;
                2
            }
            b'b' | b'B' => {
                radix = 2;
                2
            }
            b'o' | b'O' => {
                radix = 8;
                2
            }
            _ => {
                radix = 8;
                1
            }
        };
        digits = &digits[offset..];
    }
    let decode = |byte: u8| {
        match byte {
            b'0'..=b'9' => Some(u64::from(byte - b'0')),
            b'a'..=b'f' => Some(u64::from(byte - b'a' + 10)),
            b'A'..=b'F' => Some(u64::from(byte - b'A' + 10)),
            _ => None,
        }
        .filter(|digit| *digit < radix)
    };
    let limit = (isize::MAX as u64) + u64::from(negative);
    let mut value = 0_u64;
    let mut previous_digit = false;
    let mut any_digit = false;
    for (index, &byte) in digits.iter().enumerate() {
        if byte == b'_' {
            if !(previous_digit || index == 0 && prefix)
                || digits
                    .get(index + 1)
                    .and_then(|next| decode(*next))
                    .is_none()
            {
                return Err(invalid());
            }
            previous_digit = false;
        } else {
            let digit = decode(byte).ok_or_else(invalid)?;
            value = value
                .checked_mul(radix)
                .and_then(|value| value.checked_add(digit))
                .filter(|value| *value <= limit)
                .ok_or_else(invalid)?;
            previous_digit = true;
            any_digit = true;
        }
    }
    if !any_digit {
        return Err(invalid());
    }
    let signed = if negative {
        -(value as i128)
    } else {
        value as i128
    };
    Ok(signed as i64)
}

fn parse_bool(value: &OsStr) -> Result<bool, CliError> {
    match value.as_encoded_bytes() {
        b"1" | b"t" | b"T" | b"TRUE" | b"true" | b"True" => Ok(true),
        b"0" | b"f" | b"F" | b"FALSE" | b"false" | b"False" => Ok(false),
        _ => Err(CliError::argument("invalid boolean option value")),
    }
}

#[derive(Debug)]
struct CliError(&'static str);
impl CliError {
    fn argument(message: &'static str) -> Self {
        Self(message)
    }
}
fn request(options: Options) -> Value {
    if options.mode == Mode::Help {
        return json!({"method":"foreground","payload":{"action":"help"}});
    }
    if options.mode == Mode::Version {
        return json!({"method":"version","payload":{}});
    }
    let mut payload = json!({"action":match options.mode {Mode::Help=>"help",Mode::Validate=>"validate",_=>"run"}});
    if let Some(path) = options.data_dir {
        payload["dataDir"] =
            serde_json::to_value(InvokePath::from(path)).expect("native path serialization");
    }
    if let Some(path) = options.config_file {
        payload["configPath"] =
            serde_json::to_value(InvokePath::from(path)).expect("native path serialization");
    }
    for (name, value) in [
        ("configString", options.config_string),
        ("ageSecretKey", options.age_secret_key),
        ("externalController", options.external_controller),
        ("externalControllerTls", options.external_controller_tls),
        ("externalControllerUnix", options.external_controller_unix),
        ("secret", options.secret),
    ] {
        if let Some(mut value) = value {
            payload[name] = Value::String(std::mem::take(&mut *value));
        }
    }
    if let Some(mark) = options.external_controller_routing_mark {
        payload["externalControllerRoutingMark"] = Value::from(mark);
    }
    if !options.http_config_files.is_empty() {
        let paths: Vec<_> = options
            .http_config_files
            .into_iter()
            .map(InvokePath::from)
            .collect();
        payload["httpConfigPaths"] =
            serde_json::to_value(paths).expect("native path serialization");
    }
    if let Some(context) = options.http_settings.into_context() {
        payload["httpContext"] = context;
    }
    if let Some(path) = options.http_plugins_file {
        payload["httpPluginsPath"] =
            serde_json::to_value(InvokePath::from(path)).expect("native path serialization");
    }
    if let Some(path) = options.http_ca_file {
        payload["httpCaPath"] =
            serde_json::to_value(InvokePath::from(path)).expect("native path serialization");
    }
    if let Some(path) = options.dns_network_file {
        payload["dnsNetworkPath"] =
            serde_json::to_value(InvokePath::from(path)).expect("native path serialization");
    }
    if let Some(format) = options.log_format {
        payload["logFormat"] = Value::String(format.to_owned());
    }
    let mut request = json!({"method":"foreground"});
    request["payload"] = payload;
    request
}
fn call(mut request: Value) -> Result<Value, CliError> {
    let bytes = serde_json::to_vec(&request);
    for name in ["configString", "ageSecretKey", "secret"] {
        if let Some(Value::String(value)) = request["payload"].get_mut(name) {
            value.zeroize();
        }
    }
    drop(request);
    let bytes = bytes.map_err(|_| CliError("request serialization failed"))?;
    serde_json::from_slice(&invoke_owned_bytes(bytes))
        .map_err(|_| CliError("invalid Invoke response"))
}
fn render(
    response: &Value,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if response["success"] != true {
        writeln!(
            diagnostics,
            "vole: {}",
            response["error"].as_str().unwrap_or("Invoke failed")
        )?;
        return Ok(1);
    }
    let data = &response["data"];
    if let (Some(version), Some(identity)) =
        (data["version"].as_str(), data["buildIdentity"].as_str())
    {
        writeln!(output, "Vole {version}\n{identity}")?;
    } else {
        output.write_all(data["output"].as_str().unwrap_or("").as_bytes())?;
        diagnostics.write_all(data["diagnostics"].as_str().unwrap_or("").as_bytes())?;
    }
    Ok(0)
}
const DEFAULT_VALIDATE_CONFIG_YAML: &str = "proxies: []\nrules:\n  - MATCH,DIRECT\n";
const DEFAULT_COMPOSE_CONFIG_YAML: &str = "proxies:\n  - name: Sample\n    type: direct\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [Sample, DIRECT]\nrules:\n  - MATCH,PROXY\n";

const MAX_HTTP_ADDENDUM_BYTES: usize = 1024 * 1024;
const MAX_HTTP_DOCUMENTS: usize = 64;
const MAX_HTTP_SCRIPT_BYTES: usize = 256 * 1024;
const MAX_HTTP_TOTAL_SCRIPTS_BYTES: usize = 3 * 1024 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const MAX_COMPOSE_STEPS: usize = 64;
const MAX_COMPOSE_SCRIPT_BYTES: usize = 256 * 1024;
const MAX_COMPOSE_INPUT_BYTES: usize = 2 * vole::config::MAX_CONFIG_BYTES;
const MAX_AGE_KEY_BYTES: usize = 200;
const MAX_AGE_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;
const MAX_AGE_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_AGE_OVERHEAD_BYTES: usize = 64 * 1024;
const MAX_DERIVE_AGE_PAYLOAD_BYTES: usize = MAX_AGE_OVERHEAD_BYTES;
const MAX_DECRYPT_AGE_PAYLOAD_BYTES: usize =
    6 * (MAX_AGE_CIPHERTEXT_BYTES.div_ceil(3) * 4) + MAX_AGE_OVERHEAD_BYTES;

const VERSION_USAGE: &str = concat!(
    "Usage: vole version [-h]\n",
    "\n",
    "Print version, build identity, engine, and default user-agent JSON.\n",
);

const VALIDATE_CONFIG_USAGE: &str = concat!(
    "Usage: vole validate-config < payload.json\n",
    "       vole validate-config [-f <file>] [--http-config <file>]... [options]\n",
    "\n",
    "Options:\n",
    "  -f, --config <file>           Main YAML file (- reads stdin; minimal config injected when omitted with plugins)\n",
    "  --http-config, --plugin <file>\n",
    "                                HTTP rewrite plugin YAML file (repeatable; - reads stdin)\n",
    "  --script <url>=<file.js>      Prefetched JS source for a plugin script-url (repeatable)\n",
    "  --allow-missing-scripts       Allow unresolved remote script-url entries offline\n",
    "  --http-mitm                   Enable MITM in HTTP evaluation context\n",
    "  --http-mitm-exclude <pattern> Exclude a domain pattern from MITM (repeatable)\n",
    "  --http-rewrite                Enable/disable HTTP rewrites and scripts (default: true)\n",
    "  --error-format <text|json>    Error output format on stderr (default: text)\n",
    "  -h, --help                    Print this help\n",
);

const COMPOSE_USAGE: &str = concat!(
    "Usage: vole compose < payload.json\n",
    "       vole compose [-f <file>] [--global-override <file.js>]... [--override <file.js>]... [options]\n",
    "\n",
    "Options:\n",
    "  -f, --config <file>           Source YAML/URI/Base64 file (- reads stdin; minimal sample injected when omitted with overrides)\n",
    "  --profile-name <name>         Profile name passed to override scripts (default: file stem or \"default\")\n",
    "  --global-override <file.js>   Global JS override script executed left-to-right (repeatable; - reads stdin)\n",
    "  --override <file.js>          Profile JS override script executed left-to-right after globals (repeatable; - reads stdin)\n",
    "  --check                       Validate and print {\"ok\":true,\"bytes\":<n>} instead of YAML\n",
    "  --error-format <text|json>    Error output format on stderr (default: text)\n",
    "  -h, --help                    Print this help\n",
);

const EXPLAIN_ROUTE_USAGE: &str = concat!(
    "Usage: vole explain-route < payload.json\n",
    "       vole explain-route -f <file> --host <domain|ip|url> [options]\n",
    "\n",
    "Options:\n",
    "  -f, --config <file>           Main YAML file (- reads stdin)\n",
    "  -d, --data-dir <dir>          Optional data directory for read-only cached GeoData lookup\n",
    "  --host <domain|ip|url>        Target domain, IP, or HTTP(S) URL to explain\n",
    "  --mode <rule|global|direct>   Optional routing mode override\n",
    "  --disabled <idx1,idx2,...>    Comma-separated rule indices to skip (repeatable)\n",
    "  --error-format <text|json>    Error output format on stderr (default: text)\n",
    "  -h, --help                    Print this help\n",
);

const TEST_HTTP_USAGE: &str = concat!(
    "Usage: vole test-http < payload.json\n",
    "       vole test-http --http-config <file>... --url <http(s)://...> [options]\n",
    "\n",
    "Options:\n",
    "  --http-config, --plugin <file>\n",
    "                                HTTP rewrite plugin YAML file (required, repeatable; - reads stdin)\n",
    "  --script <url>=<file.js>      Prefetched JS source for a plugin script-url (repeatable)\n",
    "  --url <http(s)://...>         Target HTTP(S) URL to evaluate (required)\n",
    "  --method <METHOD>             Request HTTP method (default: GET)\n",
    "  --header <Name: Value>        Request header (repeatable)\n",
    "  --request-body <file>         Request body file (raw bytes)\n",
    "  --response-status <code>      Response HTTP status code (100-599)\n",
    "  --response-header <Name: Value>\n",
    "                                Response header (repeatable; requires --response-status)\n",
    "  --response-body <file>        Response body file (raw bytes; requires --response-status)\n",
    "  --execute-scripts             Execute matching inline/prefetched scripts\n",
    "  --http-mitm                   Enable MITM in HTTP evaluation context\n",
    "  --http-mitm-exclude <pattern> Exclude a domain pattern from MITM (repeatable)\n",
    "  --http-rewrite                Enable/disable HTTP rewrites and scripts (default: true)\n",
    "  --error-format <text|json>    Error output format on stderr (default: text)\n",
    "  -h, --help                    Print this help\n",
);

const GENERATE_CA_USAGE: &str = concat!(
    "Usage: vole generate-ca < payload.json\n",
    "       vole generate-ca [--common-name <name>] [--validity-days <days>]\n",
    "\n",
    "Options:\n",
    "  --common-name <name>          CA Common Name (default: Vole VPN)\n",
    "  --validity-days <days>        Validity period in days (1-3650, default: 3650)\n",
    "  -h, --help                    Print this help\n",
);

const GENERATE_AGE_USAGE: &str = concat!(
    "Usage: vole generate-age [-h]\n",
    "\n",
    "Generate an AGE X25519 identity and print {\"privateKey\",\"recipient\"} JSON.\n",
);

const DERIVE_AGE_USAGE: &str = concat!(
    "Usage: vole derive-age < payload.json\n",
    "       vole derive-age --key-file <file>\n",
    "\n",
    "Options:\n",
    "  --key-file <file>             AGE X25519 private key file (- reads stdin)\n",
    "  -h, --help                    Print this help\n",
);

const DECRYPT_AGE_USAGE: &str = concat!(
    "Usage: vole decrypt-age < payload.json\n",
    "       vole decrypt-age --key-file <file> -f <file> [--max-bytes <n>]\n",
    "\n",
    "Options:\n",
    "  --key-file <file>             AGE X25519 private key file (required; - reads stdin unless -f -)\n",
    "  -f, --input <file>            AGE ciphertext file (required; - reads raw bytes from stdin)\n",
    "  --max-bytes <n>               Maximum plaintext bytes (1-8388608, default: 8388608)\n",
    "  -h, --help                    Print this help\n",
);

const MEASURE_DELAY_USAGE: &str = concat!(
    "Usage: vole measure-delay -d <dir> < payload.json\n",
    "\n",
    "Options:\n",
    "  -d <dir>                      Data directory (required)\n",
    "  -h, --help                    Print this help\n",
);

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn next_flag_value(
    inline: Option<&OsStr>,
    args: &mut impl Iterator<Item = OsString>,
    missing: &'static str,
) -> Result<OsString, &'static str> {
    inline
        .map(OsStr::to_owned)
        .or_else(|| args.next())
        .ok_or(missing)
}

fn next_utf8_flag_value(
    inline: Option<&OsStr>,
    args: &mut impl Iterator<Item = OsString>,
    missing: &'static str,
    utf8_error: &'static str,
) -> Result<String, &'static str> {
    next_flag_value(inline, args, missing)?
        .into_string()
        .map_err(|_| utf8_error)
}

fn next_nonempty_path(
    inline: Option<&OsStr>,
    args: &mut impl Iterator<Item = OsString>,
    missing: &'static str,
    empty: &'static str,
) -> Result<PathBuf, &'static str> {
    let value = next_flag_value(inline, args, missing)?;
    if value.is_empty() {
        return Err(empty);
    }
    Ok(PathBuf::from(value))
}

fn parse_help_flag(inline: Option<&OsStr>) -> Result<bool, &'static str> {
    match inline {
        None => Ok(true),
        Some(value) => parse_bool(value).map_err(|e| e.0),
    }
}

fn parse_script_binding(value: &OsStr) -> Result<(String, PathBuf), &'static str> {
    let encoded = value.as_encoded_bytes();
    let Some(equals) = encoded.iter().position(|byte| *byte == b'=') else {
        return Err("--script must be formatted as <url>=<file.js>");
    };
    let url =
        std::str::from_utf8(&encoded[..equals]).map_err(|_| "--script URL must be valid UTF-8")?;
    if url.is_empty() {
        return Err("--script URL must not be empty");
    }
    // '=' is a single ASCII byte, so slicing immediately after it preserves
    // the original platform OsStr encoding on Unix and Windows.
    let path_os = unsafe { OsStr::from_encoded_bytes_unchecked(&encoded[equals + 1..]) };
    if path_os.is_empty() {
        return Err("--script file path must not be empty");
    }
    Ok((url.to_owned(), PathBuf::from(path_os)))
}

fn parse_header_pair(value: &str) -> Result<[String; 2], &'static str> {
    let (name, val) = value
        .split_once(':')
        .ok_or("header must be formatted as Name: Value")?;
    let name = name.trim_matches([' ', '\t']);
    let val = val.trim_matches([' ', '\t']);
    if name.is_empty() {
        return Err("header name must not be empty");
    }
    Ok([name.to_owned(), val.to_owned()])
}

fn make_override_id(prefix: &str, index: usize, path: &Path) -> String {
    let mut sanitized = String::new();
    if path == Path::new("-") {
        sanitized.push_str("stdin");
    } else if let Some(stem) = path.file_stem().and_then(OsStr::to_str) {
        for byte in stem.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
                sanitized.push(char::from(byte));
            } else if !sanitized.ends_with('_') {
                sanitized.push('_');
            }
        }
        let trimmed = sanitized.trim_matches('_').to_owned();
        sanitized = trimmed;
    }
    if sanitized.is_empty() {
        sanitized.push_str("script");
    }
    let mut id = format!("{prefix}-{index}-{sanitized}");
    if id.len() > 96 {
        id.truncate(96);
    }
    id
}

fn ensure_single_stdin<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Result<(), &'static str> {
    let stdin_count = paths
        .into_iter()
        .filter(|path| *path == Path::new("-"))
        .count();
    if stdin_count > 1 {
        return Err("stdin (-) may only be used once");
    }
    Ok(())
}

fn read_bounded_stream_into(
    reader: impl Read,
    limit: usize,
    label: &str,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    reader
        .take((limit as u64).saturating_add(1))
        .read_to_end(out)
        .map_err(|error| format!("failed to read {label} ({:?})", error.kind()))?;
    if out.len() > limit {
        return Err(format!("{label} exceeds {limit}-byte limit"));
    }
    Ok(())
}

fn read_regular_file_into(
    path: &Path,
    limit: usize,
    label: &str,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("failed to read {label} ({:?})", error.kind()))?;
    if !metadata.is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    if metadata.len() > limit as u64 {
        return Err(format!("{label} exceeds {limit}-byte limit"));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| format!("failed to read {label} ({:?})", error.kind()))?;
    let opened_metadata = file
        .metadata()
        .map_err(|error| format!("failed to read {label} ({:?})", error.kind()))?;
    if !opened_metadata.is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    read_bounded_stream_into(file, limit, label, out)
}

struct InputReader<R> {
    stdin: Option<R>,
}

impl<R: Read> InputReader<R> {
    fn new(stdin: R) -> Self {
        Self { stdin: Some(stdin) }
    }

    fn read_bytes_into(
        &mut self,
        path: &Path,
        limit: usize,
        label: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if path.as_os_str().is_empty() {
            return Err(format!("{label} path must not be empty"));
        }
        if path == Path::new("-") {
            let stdin = self
                .stdin
                .take()
                .ok_or_else(|| "stdin (-) may only be used once".to_owned())?;
            read_bounded_stream_into(stdin, limit, label, out)
        } else {
            read_regular_file_into(path, limit, label, out)
        }
    }

    fn read_bytes(&mut self, path: &Path, limit: usize, label: &str) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        self.read_bytes_into(path, limit, label, &mut bytes)?;
        Ok(bytes)
    }

    fn read_utf8_no_nul(
        &mut self,
        path: &Path,
        limit: usize,
        label: &str,
    ) -> Result<String, String> {
        let bytes = self.read_bytes(path, limit, label)?;
        if bytes.contains(&0) {
            return Err(format!("{label} must not contain NUL bytes"));
        }
        String::from_utf8(bytes).map_err(|_| format!("{label} must be valid UTF-8"))
    }

    fn read_secret_utf8_no_nul(
        &mut self,
        path: &Path,
        limit: usize,
        label: &str,
    ) -> Result<Zeroizing<String>, String> {
        let mut bytes = Zeroizing::new(Vec::new());
        self.read_bytes_into(path, limit, label, &mut bytes)?;
        if bytes.contains(&0) {
            return Err(format!("{label} must not contain NUL bytes"));
        }
        let raw = std::mem::take(&mut *bytes);
        String::from_utf8(raw).map(Zeroizing::new).map_err(|err| {
            drop(Zeroizing::new(err.into_bytes()));
            format!("{label} must be valid UTF-8")
        })
    }
}

enum LoadedHttpPlugins {
    None,
    RawYamls(Vec<String>),
    ManagedPlugins(Vec<Value>),
}

fn read_http_plugin_inputs<R: Read>(
    reader: &mut InputReader<R>,
    plugin_paths: &[PathBuf],
    script_bindings: &[(String, PathBuf)],
) -> Result<LoadedHttpPlugins, String> {
    if plugin_paths.is_empty() {
        return Ok(LoadedHttpPlugins::None);
    }
    if plugin_paths.len() > MAX_HTTP_DOCUMENTS {
        return Err("too many HTTP plugin files".to_owned());
    }
    let mut remaining_yaml = MAX_HTTP_ADDENDUM_BYTES;
    let mut yamls = Vec::with_capacity(plugin_paths.len());
    for path in plugin_paths {
        let yaml = reader.read_utf8_no_nul(path, remaining_yaml, "HTTP plugin")?;
        remaining_yaml -= yaml.len();
        yamls.push(yaml);
    }
    if script_bindings.is_empty() {
        return Ok(LoadedHttpPlugins::RawYamls(yamls));
    }
    let mut remaining_scripts = MAX_HTTP_TOTAL_SCRIPTS_BYTES;
    let mut scripts = BTreeMap::new();
    for (url, path) in script_bindings {
        let limit = remaining_scripts.min(MAX_HTTP_SCRIPT_BYTES);
        let source = reader.read_utf8_no_nul(path, limit, "HTTP script")?;
        remaining_scripts -= source.len();
        scripts.insert(url.clone(), source);
    }
    let plugins: Vec<Value> = yamls
        .into_iter()
        .enumerate()
        .map(|(index, yaml)| {
            let digest = hex_sha256(yaml.as_bytes());
            json!({
                "id": format!("plugin-{}", index + 1),
                "yaml": yaml,
                "digest": digest,
                "scripts": scripts,
            })
        })
        .collect();
    Ok(LoadedHttpPlugins::ManagedPlugins(plugins))
}

#[derive(serde::Deserialize)]
struct RawInvokeResponse<'a> {
    success: bool,
    #[serde(default, borrow)]
    data: Option<&'a serde_json::value::RawValue>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ErrorFormat {
    #[default]
    Text,
    Json,
}

fn parse_error_format(value: &str) -> Result<ErrorFormat, &'static str> {
    match value.to_ascii_lowercase().as_str() {
        "text" => Ok(ErrorFormat::Text),
        "json" => Ok(ErrorFormat::Json),
        _ => Err("--error-format must be text or json"),
    }
}

fn detect_error_format(args: &[OsString]) -> ErrorFormat {
    let mut format = ErrorFormat::Text;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Ok(Some((flag, inline))) = flag_parts(arg) else {
            continue;
        };
        if flag == b"error-format" {
            let value = inline
                .and_then(OsStr::to_str)
                .or_else(|| iter.next().and_then(|v| v.to_str()));
            if let Some(value) = value
                && let Ok(parsed) = parse_error_format(value)
            {
                format = parsed;
            }
        }
    }
    format
}

fn write_cli_error(
    format: ErrorFormat,
    diagnostics: &mut impl Write,
    code: &str,
    message: &str,
) -> io::Result<()> {
    match format {
        ErrorFormat::Text => writeln!(diagnostics, "vole: {message}"),
        ErrorFormat::Json => {
            serde_json::to_writer(
                &mut *diagnostics,
                &json!({
                    "ok": false,
                    "code": code,
                    "error": message,
                }),
            )
            .map_err(io::Error::other)?;
            writeln!(diagnostics)
        }
    }
}

fn write_usage_error_formatted(
    format: ErrorFormat,
    diagnostics: &mut impl Write,
    message: Option<&str>,
    usage: &str,
) -> io::Result<u8> {
    match format {
        ErrorFormat::Text => write_usage_error(diagnostics, message, usage),
        ErrorFormat::Json => {
            write_cli_error(
                ErrorFormat::Json,
                diagnostics,
                "usage_error",
                message.unwrap_or("invalid arguments"),
            )?;
            Ok(2)
        }
    }
}

fn parse_disabled_indices(value: &str) -> Result<Vec<usize>, &'static str> {
    if value.is_empty() {
        return Err("--disabled must be a comma-separated list of rule indices");
    }
    let mut indices = Vec::new();
    for part in value.split(',') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err("--disabled indices must be non-negative integers");
        }
        let index = part
            .parse::<usize>()
            .map_err(|_| "--disabled index is out of range")?;
        indices.push(index);
    }
    Ok(indices)
}

fn invoke_envelope_json_formatted(
    method: &str,
    mut envelope: Zeroizing<Vec<u8>>,
    error_format: ErrorFormat,
    error_code: &str,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let bytes = Zeroizing::new(invoke_owned_bytes(std::mem::take(&mut *envelope)));
    let response: RawInvokeResponse<'_> =
        serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if response.success {
        let data = response
            .data
            .ok_or_else(|| io::Error::other(format!("invalid {method} response")))?;
        output.write_all(data.get().as_bytes())?;
        Ok(0)
    } else {
        write_cli_error(
            error_format,
            diagnostics,
            error_code,
            response.error.as_deref().unwrap_or("Invoke failed"),
        )?;
        Ok(1)
    }
}

fn invoke_envelope_json(
    method: &str,
    envelope: Zeroizing<Vec<u8>>,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_envelope_json_formatted(
        method,
        envelope,
        ErrorFormat::Text,
        "invoke_error",
        output,
        diagnostics,
    )
}

fn invoke_value_json_formatted(
    method: &str,
    payload: Value,
    error_format: ErrorFormat,
    error_code: &str,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let mut envelope = Zeroizing::new(Vec::new());
    serde_json::to_writer(
        &mut *envelope,
        &json!({"method": method, "payload": payload}),
    )
    .map_err(io::Error::other)?;
    invoke_envelope_json_formatted(
        method,
        envelope,
        error_format,
        error_code,
        output,
        diagnostics,
    )
}

fn invoke_value_json(
    method: &str,
    payload: Value,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_value_json_formatted(
        method,
        payload,
        ErrorFormat::Text,
        "invoke_error",
        output,
        diagnostics,
    )
}

fn write_usage_error(
    diagnostics: &mut impl Write,
    message: Option<&str>,
    usage: &str,
) -> io::Result<u8> {
    if let Some(message) = message {
        writeln!(diagnostics, "vole: {message}")?;
    }
    diagnostics.write_all(usage.as_bytes())?;
    Ok(2)
}

fn version_cli(output: &mut impl Write, diagnostics: &mut impl Write) -> io::Result<u8> {
    let response = match call(json!({"method":"version","payload":{}})) {
        Ok(response) => response,
        Err(error) => {
            writeln!(diagnostics, "vole: {}", error.0)?;
            return Ok(1);
        }
    };
    if response["success"] == true {
        if !response["data"].is_object() {
            writeln!(diagnostics, "vole: invalid version response")?;
            return Ok(1);
        }
        serde_json::to_writer(output, &response["data"]).map_err(io::Error::other)?;
        Ok(0)
    } else {
        writeln!(
            diagnostics,
            "vole: {}",
            response["error"].as_str().unwrap_or("version failed")
        )?;
        Ok(1)
    }
}

fn run_version_subcommand(
    args: Vec<OsString>,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if args.is_empty() {
        return version_cli(output, diagnostics);
    }
    let mut iter = args.into_iter();
    if let Some(arg) = iter.next()
        && let Ok(Some((flag, inline))) = flag_parts(&arg)
        && matches!(flag, b"h" | b"help")
        && parse_help_flag(inline) == Ok(true)
    {
        output.write_all(VERSION_USAGE.as_bytes())?;
        return Ok(0);
    }
    write_usage_error(diagnostics, None, VERSION_USAGE)
}

fn compose_envelope(
    mut envelope: Zeroizing<Vec<u8>>,
    check: bool,
    error_format: ErrorFormat,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let bytes = Zeroizing::new(invoke_owned_bytes(std::mem::take(&mut *envelope)));
    let response: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if response["success"] == true {
        let yaml = response["data"]["configYaml"]
            .as_str()
            .ok_or_else(|| io::Error::other("invalid composeConfig response"))?;
        if check {
            writeln!(output, r#"{{"ok":true,"bytes":{}}}"#, yaml.len())?;
        } else {
            output.write_all(yaml.as_bytes())?;
        }
        Ok(0)
    } else {
        write_cli_error(
            error_format,
            diagnostics,
            "compose_error",
            response["error"].as_str().unwrap_or("composeConfig failed"),
        )?;
        Ok(1)
    }
}

fn compose_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let limit = vole::invoke::MAX_COMPOSE_PAYLOAD_BYTES;
    let mut payload = Zeroizing::new(Vec::new());
    input.take(limit as u64 + 1).read_to_end(&mut payload)?;
    if payload.len() > limit {
        writeln!(diagnostics, "vole: composeConfig payload exceeds limit")?;
        return Ok(1);
    }
    // Parse exactly one JSON value before embedding it in our fixed-method envelope.
    let raw: &serde_json::value::RawValue = match serde_json::from_slice(&payload) {
        Ok(raw) => raw,
        Err(_) => {
            writeln!(diagnostics, "vole: invalid composeConfig JSON payload")?;
            return Ok(1);
        }
    };
    let mut envelope = Zeroizing::new(Vec::with_capacity(raw.get().len() + 48));
    envelope.extend_from_slice(br#"{"method":"composeConfig","payload":"#);
    envelope.extend_from_slice(raw.get().as_bytes());
    envelope.push(b'}');
    drop(payload);
    compose_envelope(envelope, false, ErrorFormat::Text, output, diagnostics)
}

#[derive(Default)]
struct ComposeFlags {
    config_file: Option<PathBuf>,
    profile_name: Option<String>,
    global_overrides: Vec<PathBuf>,
    overrides: Vec<PathBuf>,
    check: bool,
    error_format: ErrorFormat,
}

enum ParsedSubcommand<T> {
    Help,
    Flags(T),
}

fn parse_compose_flags(
    args: Vec<OsString>,
) -> Result<ParsedSubcommand<ComposeFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut opts = ComposeFlags::default();
    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"f" | b"config" => {
                opts.config_file = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for -f/--config",
                    "-f/--config path must not be empty",
                )?);
            }
            b"profile-name" => {
                opts.profile_name = Some(next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --profile-name",
                    "--profile-name requires UTF-8",
                )?);
            }
            b"global-override" => {
                opts.global_overrides.push(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --global-override",
                    "--global-override path must not be empty",
                )?);
            }
            b"override" => {
                opts.overrides.push(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --override",
                    "--override path must not be empty",
                )?);
            }
            b"check" => {
                opts.check = inline.map_or(Ok(true), parse_bool).map_err(|e| e.0)?;
            }
            b"error-format" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --error-format",
                    "--error-format requires UTF-8",
                )?;
                opts.error_format = parse_error_format(&value)?;
            }
            _ => return Err("unknown option"),
        }
    }
    if opts.config_file.is_none() && opts.global_overrides.is_empty() && opts.overrides.is_empty() {
        return Err("either -f/--config or an override script is required");
    }
    ensure_single_stdin(
        opts.config_file
            .as_deref()
            .into_iter()
            .chain(opts.global_overrides.iter().map(PathBuf::as_path))
            .chain(opts.overrides.iter().map(PathBuf::as_path)),
    )?;
    Ok(ParsedSubcommand::Flags(opts))
}

fn run_compose_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if args.is_empty() {
        return compose_cli(input, output, diagnostics);
    }
    let hinted_format = detect_error_format(&args);
    let opts = match parse_compose_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(COMPOSE_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => {
            return write_usage_error_formatted(
                hinted_format,
                diagnostics,
                Some(message),
                COMPOSE_USAGE,
            );
        }
    };
    let total_overrides = opts.global_overrides.len() + opts.overrides.len();
    if total_overrides > MAX_COMPOSE_STEPS {
        write_cli_error(
            opts.error_format,
            diagnostics,
            "input_error",
            "too many override scripts",
        )?;
        return Ok(1);
    }
    let mut reader = InputReader::new(input);
    let source_yaml = match &opts.config_file {
        Some(path) => match reader.read_utf8_no_nul(
            path,
            vole::config::MAX_CONFIG_BYTES,
            "source configuration",
        ) {
            Ok(yaml) => yaml,
            Err(error) => {
                write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
                return Ok(1);
            }
        },
        None => DEFAULT_COMPOSE_CONFIG_YAML.to_owned(),
    };
    let profile_name = opts.profile_name.unwrap_or_else(|| {
        opts.config_file
            .as_deref()
            .filter(|path| *path != Path::new("-"))
            .and_then(|path| path.file_stem())
            .and_then(OsStr::to_str)
            .filter(|stem| !stem.is_empty())
            .unwrap_or("default")
            .to_owned()
    });
    let mut remaining = MAX_COMPOSE_INPUT_BYTES.saturating_sub(source_yaml.len());
    let mut read_override_list = |paths: &[PathBuf], prefix: &str| -> Result<Vec<Value>, String> {
        let mut entries = Vec::with_capacity(paths.len());
        for (idx, path) in paths.iter().enumerate() {
            let limit = remaining.min(MAX_COMPOSE_SCRIPT_BYTES);
            let script = reader.read_utf8_no_nul(path, limit, "override script")?;
            remaining -= script.len();
            entries.push(json!({
                "id": make_override_id(prefix, idx + 1, path),
                "script": script,
            }));
        }
        // composeConfig evaluates local lists from last entry to first; reverse
        // so CLI flags execute left-to-right.
        entries.reverse();
        Ok(entries)
    };
    let global_local = match read_override_list(&opts.global_overrides, "global") {
        Ok(list) => list,
        Err(error) => {
            write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
            return Ok(1);
        }
    };
    let profile_local = match read_override_list(&opts.overrides, "override") {
        Ok(list) => list,
        Err(error) => {
            write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
            return Ok(1);
        }
    };
    let mut payload = json!({
        "sourceYaml": source_yaml,
        "profileName": profile_name,
    });
    if !global_local.is_empty() {
        payload["globalOverrides"] = json!({"local": global_local});
    }
    if !profile_local.is_empty() {
        payload["profileOverrides"] = json!({"local": profile_local});
    }
    let mut envelope = Zeroizing::new(Vec::new());
    serde_json::to_writer(
        &mut *envelope,
        &json!({"method": "composeConfig", "payload": payload}),
    )
    .map_err(io::Error::other)?;
    compose_envelope(envelope, opts.check, opts.error_format, output, diagnostics)
}

fn invoke_json_cli(
    method: &str,
    limit: usize,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let mut payload = Zeroizing::new(Vec::new());
    input.take(limit as u64 + 1).read_to_end(&mut payload)?;
    if payload.len() > limit {
        writeln!(diagnostics, "vole: {method} payload exceeds limit")?;
        return Ok(1);
    }
    let raw: &serde_json::value::RawValue = match serde_json::from_slice(&payload) {
        Ok(raw) => raw,
        Err(_) => {
            writeln!(diagnostics, "vole: invalid {method} JSON payload")?;
            return Ok(1);
        }
    };
    let mut envelope = Zeroizing::new(Vec::with_capacity(raw.get().len() + method.len() + 32));
    envelope.extend_from_slice(br#"{"method":""#);
    envelope.extend_from_slice(method.as_bytes());
    envelope.extend_from_slice(br#"","payload":"#);
    envelope.extend_from_slice(raw.get().as_bytes());
    envelope.push(b'}');
    drop(payload);
    invoke_envelope_json(method, envelope, output, diagnostics)
}

fn explain_route_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_json_cli(
        "explainRoute",
        vole::invoke::MAX_EXPLAIN_ROUTE_PAYLOAD_BYTES,
        input,
        output,
        diagnostics,
    )
}

struct ExplainRouteFlags {
    config_file: PathBuf,
    data_dir: Option<PathBuf>,
    host: String,
    mode: Option<String>,
    disabled: Vec<usize>,
    error_format: ErrorFormat,
}

fn parse_explain_route_flags(
    args: Vec<OsString>,
) -> Result<ParsedSubcommand<ExplainRouteFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut config_file = None;
    let mut data_dir = None;
    let mut host = None;
    let mut mode = None;
    let mut disabled = Vec::new();
    let mut error_format = ErrorFormat::Text;
    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"f" | b"config" => {
                config_file = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for -f/--config",
                    "-f/--config path must not be empty",
                )?);
            }
            b"d" | b"data-dir" => {
                let path = next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for -d/--data-dir",
                    "-d/--data-dir path must not be empty",
                )?;
                if path == Path::new("-") {
                    return Err("-d/--data-dir must be a directory path, not stdin (-)");
                }
                data_dir = Some(path);
            }
            b"host" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --host",
                    "--host requires UTF-8",
                )?;
                if value.is_empty() {
                    return Err("--host must not be empty");
                }
                host = Some(value);
            }
            b"mode" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --mode",
                    "--mode requires UTF-8",
                )?
                .to_ascii_lowercase();
                if !matches!(value.as_str(), "rule" | "global" | "direct") {
                    return Err("--mode must be rule, global, or direct");
                }
                mode = Some(value);
            }
            b"disabled" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --disabled",
                    "--disabled requires UTF-8",
                )?;
                disabled.extend(parse_disabled_indices(&value)?);
            }
            b"error-format" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --error-format",
                    "--error-format requires UTF-8",
                )?;
                error_format = parse_error_format(&value)?;
            }
            _ => return Err("unknown option"),
        }
    }
    let config_file = config_file.ok_or("missing required -f/--config")?;
    let host = host.ok_or("missing required --host")?;
    Ok(ParsedSubcommand::Flags(ExplainRouteFlags {
        config_file,
        data_dir,
        host,
        mode,
        disabled,
        error_format,
    }))
}

fn run_explain_route_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if args.is_empty() {
        return explain_route_cli(input, output, diagnostics);
    }
    let hinted_format = detect_error_format(&args);
    let opts = match parse_explain_route_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(EXPLAIN_ROUTE_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => {
            return write_usage_error_formatted(
                hinted_format,
                diagnostics,
                Some(message),
                EXPLAIN_ROUTE_USAGE,
            );
        }
    };
    let mut reader = InputReader::new(input);
    let config_yaml = match reader.read_utf8_no_nul(
        &opts.config_file,
        vole::config::MAX_CONFIG_BYTES,
        "configuration",
    ) {
        Ok(yaml) => yaml,
        Err(error) => {
            write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
            return Ok(1);
        }
    };
    let mut payload = json!({
        "host": opts.host,
        "configYaml": config_yaml,
    });
    if let Some(mode) = opts.mode {
        payload["mode"] = Value::String(mode);
    }
    if !opts.disabled.is_empty() {
        payload["disabled"] = json!(opts.disabled);
    }
    if let Some(data_dir) = opts.data_dir {
        payload["dataDir"] =
            serde_json::to_value(InvokePath::from(data_dir)).expect("native path serialization");
    }
    invoke_value_json_formatted(
        "explainRoute",
        payload,
        opts.error_format,
        "explain_error",
        output,
        diagnostics,
    )
}

fn validate_config_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_json_cli(
        "validateConfig",
        vole::invoke::MAX_VALIDATE_CONFIG_PAYLOAD_BYTES,
        input,
        output,
        diagnostics,
    )
}

#[derive(Default)]
struct ValidateConfigFlags {
    config_file: Option<PathBuf>,
    http_config_files: Vec<PathBuf>,
    scripts: Vec<(String, PathBuf)>,
    allow_missing_scripts: bool,
    http_settings: HttpOptions,
    error_format: ErrorFormat,
}

fn parse_validate_config_flags(
    args: Vec<OsString>,
) -> Result<ParsedSubcommand<ValidateConfigFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut opts = ValidateConfigFlags::default();
    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"f" | b"config" => {
                opts.config_file = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for -f/--config",
                    "-f/--config path must not be empty",
                )?);
            }
            b"http-config" | b"plugin" => {
                opts.http_config_files.push(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --http-config/--plugin",
                    "--http-config/--plugin path must not be empty",
                )?);
            }
            b"script" => {
                let value = next_flag_value(inline, &mut iter, "missing value for --script")?;
                opts.scripts.push(parse_script_binding(&value)?);
            }
            b"allow-missing-scripts" => {
                opts.allow_missing_scripts =
                    inline.map_or(Ok(true), parse_bool).map_err(|e| e.0)?;
            }
            b"http-mitm" => {
                opts.http_settings.mitm_enabled =
                    Some(inline.map_or(Ok(true), parse_bool).map_err(|e| e.0)?);
            }
            b"http-rewrite" => {
                opts.http_settings.rewrite_enabled =
                    Some(inline.map_or(Ok(true), parse_bool).map_err(|e| e.0)?);
            }
            b"http-mitm-exclude" => {
                opts.http_settings
                    .exclude_domains
                    .push(next_utf8_flag_value(
                        inline,
                        &mut iter,
                        "missing value for --http-mitm-exclude",
                        "--http-mitm-exclude requires UTF-8",
                    )?);
            }
            b"error-format" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --error-format",
                    "--error-format requires UTF-8",
                )?;
                opts.error_format = parse_error_format(&value)?;
            }
            _ => return Err("unknown option"),
        }
    }
    if opts.config_file.is_none() && opts.http_config_files.is_empty() {
        return Err("either -f/--config or --http-config/--plugin is required");
    }
    if !opts.scripts.is_empty() && opts.http_config_files.is_empty() {
        return Err("--script requires at least one --http-config/--plugin");
    }
    ensure_single_stdin(
        opts.config_file
            .as_deref()
            .into_iter()
            .chain(opts.http_config_files.iter().map(PathBuf::as_path))
            .chain(opts.scripts.iter().map(|(_, path)| path.as_path())),
    )?;
    Ok(ParsedSubcommand::Flags(opts))
}

fn run_validate_config_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if args.is_empty() {
        return validate_config_cli(input, output, diagnostics);
    }
    let hinted_format = detect_error_format(&args);
    let opts = match parse_validate_config_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(VALIDATE_CONFIG_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => {
            return write_usage_error_formatted(
                hinted_format,
                diagnostics,
                Some(message),
                VALIDATE_CONFIG_USAGE,
            );
        }
    };
    let mut reader = InputReader::new(input);
    let config_yaml = match &opts.config_file {
        Some(path) => {
            match reader.read_utf8_no_nul(path, vole::config::MAX_CONFIG_BYTES, "configuration") {
                Ok(yaml) => yaml,
                Err(error) => {
                    write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
                    return Ok(1);
                }
            }
        }
        None => DEFAULT_VALIDATE_CONFIG_YAML.to_owned(),
    };
    let http_inputs =
        match read_http_plugin_inputs(&mut reader, &opts.http_config_files, &opts.scripts) {
            Ok(inputs) => inputs,
            Err(error) => {
                write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
                return Ok(1);
            }
        };
    let mut payload = json!({ "configYaml": config_yaml });
    match http_inputs {
        LoadedHttpPlugins::None => {}
        LoadedHttpPlugins::RawYamls(yamls) => {
            payload["httpConfigYamls"] = json!(yamls);
        }
        LoadedHttpPlugins::ManagedPlugins(plugins) => {
            payload["httpPlugins"] = json!(plugins);
        }
    }
    if opts.allow_missing_scripts {
        payload["allowMissingScripts"] = Value::Bool(true);
    }
    if let Some(context) = opts.http_settings.into_context() {
        payload["httpContext"] = context;
    }
    invoke_value_json_formatted(
        "validateConfig",
        payload,
        opts.error_format,
        "validation_error",
        output,
        diagnostics,
    )
}

fn test_http_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_json_cli(
        "testHttp",
        vole::invoke::MAX_TEST_HTTP_PAYLOAD_BYTES,
        input,
        output,
        diagnostics,
    )
}

#[derive(Default)]
struct TestHttpFlags {
    http_config_files: Vec<PathBuf>,
    scripts: Vec<(String, PathBuf)>,
    url: Option<String>,
    method: Option<String>,
    headers: Vec<[String; 2]>,
    request_body: Option<PathBuf>,
    response_status: Option<u16>,
    response_headers: Vec<[String; 2]>,
    response_body: Option<PathBuf>,
    execute_scripts: bool,
    http_settings: HttpOptions,
    error_format: ErrorFormat,
}

fn parse_test_http_flags(
    args: Vec<OsString>,
) -> Result<ParsedSubcommand<TestHttpFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut opts = TestHttpFlags::default();
    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"http-config" | b"plugin" => {
                opts.http_config_files.push(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --http-config/--plugin",
                    "--http-config/--plugin path must not be empty",
                )?);
            }
            b"script" => {
                let value = next_flag_value(inline, &mut iter, "missing value for --script")?;
                opts.scripts.push(parse_script_binding(&value)?);
            }
            b"url" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --url",
                    "--url requires UTF-8",
                )?;
                if value.is_empty() {
                    return Err("--url must not be empty");
                }
                opts.url = Some(value);
            }
            b"method" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --method",
                    "--method requires UTF-8",
                )?;
                if value.is_empty() {
                    return Err("--method must not be empty");
                }
                opts.method = Some(value);
            }
            b"header" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --header",
                    "--header requires UTF-8",
                )?;
                opts.headers.push(parse_header_pair(&value)?);
            }
            b"request-body" => {
                opts.request_body = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --request-body",
                    "--request-body path must not be empty",
                )?);
            }
            b"response-status" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --response-status",
                    "--response-status requires UTF-8",
                )?;
                let status = value
                    .parse::<u16>()
                    .ok()
                    .filter(|code| (100..=599).contains(code))
                    .ok_or("--response-status must be an integer between 100 and 599")?;
                opts.response_status = Some(status);
            }
            b"response-header" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --response-header",
                    "--response-header requires UTF-8",
                )?;
                opts.response_headers.push(parse_header_pair(&value)?);
            }
            b"response-body" => {
                opts.response_body = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --response-body",
                    "--response-body path must not be empty",
                )?);
            }
            b"execute-scripts" => {
                opts.execute_scripts = inline.map_or(Ok(true), parse_bool).map_err(|e| e.0)?;
            }
            b"http-mitm" => {
                opts.http_settings.mitm_enabled =
                    Some(inline.map_or(Ok(true), parse_bool).map_err(|e| e.0)?);
            }
            b"http-rewrite" => {
                opts.http_settings.rewrite_enabled =
                    Some(inline.map_or(Ok(true), parse_bool).map_err(|e| e.0)?);
            }
            b"http-mitm-exclude" => {
                opts.http_settings
                    .exclude_domains
                    .push(next_utf8_flag_value(
                        inline,
                        &mut iter,
                        "missing value for --http-mitm-exclude",
                        "--http-mitm-exclude requires UTF-8",
                    )?);
            }
            b"error-format" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --error-format",
                    "--error-format requires UTF-8",
                )?;
                opts.error_format = parse_error_format(&value)?;
            }
            _ => return Err("unknown option"),
        }
    }
    if opts.http_config_files.is_empty() {
        return Err("missing required --http-config/--plugin");
    }
    if opts.url.is_none() {
        return Err("missing required --url");
    }
    if opts.response_status.is_none()
        && (!opts.response_headers.is_empty() || opts.response_body.is_some())
    {
        return Err("--response-header and --response-body require --response-status");
    }
    ensure_single_stdin(
        opts.http_config_files
            .iter()
            .map(PathBuf::as_path)
            .chain(opts.scripts.iter().map(|(_, path)| path.as_path()))
            .chain(opts.request_body.as_deref())
            .chain(opts.response_body.as_deref()),
    )?;
    Ok(ParsedSubcommand::Flags(opts))
}

fn run_test_http_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if args.is_empty() {
        return test_http_cli(input, output, diagnostics);
    }
    let hinted_format = detect_error_format(&args);
    let opts = match parse_test_http_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(TEST_HTTP_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => {
            return write_usage_error_formatted(
                hinted_format,
                diagnostics,
                Some(message),
                TEST_HTTP_USAGE,
            );
        }
    };
    let mut reader = InputReader::new(input);
    let http_inputs =
        match read_http_plugin_inputs(&mut reader, &opts.http_config_files, &opts.scripts) {
            Ok(inputs) => inputs,
            Err(error) => {
                write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
                return Ok(1);
            }
        };
    let request_body_b64 = match &opts.request_body {
        Some(path) => match reader.read_bytes(path, MAX_HTTP_BODY_BYTES, "request body") {
            Ok(bytes) => Some(STANDARD.encode(&bytes)),
            Err(error) => {
                write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
                return Ok(1);
            }
        },
        None => None,
    };
    let response_body_b64 = match &opts.response_body {
        Some(path) => match reader.read_bytes(path, MAX_HTTP_BODY_BYTES, "response body") {
            Ok(bytes) => Some(STANDARD.encode(&bytes)),
            Err(error) => {
                write_cli_error(opts.error_format, diagnostics, "input_error", &error)?;
                return Ok(1);
            }
        },
        None => None,
    };
    let mut payload = json!({
        "url": opts.url.expect("validated required url"),
    });
    match http_inputs {
        LoadedHttpPlugins::None => {}
        LoadedHttpPlugins::RawYamls(yamls) => {
            payload["httpConfigYamls"] = json!(yamls);
        }
        LoadedHttpPlugins::ManagedPlugins(plugins) => {
            payload["httpPlugins"] = json!(plugins);
        }
    }
    if let Some(context) = opts.http_settings.into_context() {
        payload["httpContext"] = context;
    }
    if opts.execute_scripts {
        payload["executeScripts"] = Value::Bool(true);
    }
    let has_request_flags =
        opts.method.is_some() || !opts.headers.is_empty() || request_body_b64.is_some();
    if has_request_flags || opts.execute_scripts {
        let mut request = json!({
            "method": opts.method.unwrap_or_else(|| "GET".to_owned()),
            "headers": opts.headers,
        });
        if let Some(body) = request_body_b64 {
            request["bodyBase64"] = Value::String(body);
        }
        payload["request"] = request;
    }
    if let Some(status) = opts.response_status {
        let mut response = json!({
            "status": status,
            "headers": opts.response_headers,
        });
        if let Some(body) = response_body_b64 {
            response["bodyBase64"] = Value::String(body);
        }
        payload["response"] = response;
    }
    invoke_value_json_formatted(
        "testHttp",
        payload,
        opts.error_format,
        "http_test_error",
        output,
        diagnostics,
    )
}

fn generate_ca_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_json_cli(
        "generateCertificateAuthority",
        vole::invoke::MAX_GENERATE_CA_PAYLOAD_BYTES,
        input,
        output,
        diagnostics,
    )
}

#[derive(Default)]
struct GenerateCaFlags {
    common_name: Option<String>,
    validity_days: Option<u32>,
}

fn parse_generate_ca_flags(
    args: Vec<OsString>,
) -> Result<ParsedSubcommand<GenerateCaFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut opts = GenerateCaFlags::default();
    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"common-name" => {
                opts.common_name = Some(next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --common-name",
                    "--common-name requires UTF-8",
                )?);
            }
            b"validity-days" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --validity-days",
                    "--validity-days requires UTF-8",
                )?;
                let days = value
                    .parse::<u32>()
                    .map_err(|_| "--validity-days must be an unsigned integer")?;
                opts.validity_days = Some(days);
            }
            _ => return Err("unknown option"),
        }
    }
    Ok(ParsedSubcommand::Flags(opts))
}

fn run_generate_ca_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if args.is_empty() {
        return generate_ca_cli(input, output, diagnostics);
    }
    let opts = match parse_generate_ca_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(GENERATE_CA_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => return write_usage_error(diagnostics, Some(message), GENERATE_CA_USAGE),
    };
    let mut payload = serde_json::Map::new();
    if let Some(common_name) = opts.common_name {
        payload.insert("commonName".into(), Value::String(common_name));
    }
    if let Some(validity_days) = opts.validity_days {
        payload.insert("validityDays".into(), Value::from(validity_days));
    }
    invoke_value_json(
        "generateCertificateAuthority",
        Value::Object(payload),
        output,
        diagnostics,
    )
}

fn generate_age_cli(output: &mut impl Write, diagnostics: &mut impl Write) -> io::Result<u8> {
    let envelope = Zeroizing::new(br#"{"method":"generateAgeIdentity","payload":{}}"#.to_vec());
    invoke_envelope_json("generateAgeIdentity", envelope, output, diagnostics)
}

fn run_generate_age_subcommand(
    args: Vec<OsString>,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    if args.is_empty() {
        return generate_age_cli(output, diagnostics);
    }
    let mut iter = args.into_iter();
    if let Some(arg) = iter.next()
        && let Ok(Some((flag, inline))) = flag_parts(&arg)
        && matches!(flag, b"h" | b"help")
        && parse_help_flag(inline) == Ok(true)
    {
        output.write_all(GENERATE_AGE_USAGE.as_bytes())?;
        return Ok(0);
    }
    write_usage_error(diagnostics, None, GENERATE_AGE_USAGE)
}

fn derive_age_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_json_cli(
        "deriveAgeRecipient",
        MAX_DERIVE_AGE_PAYLOAD_BYTES,
        input,
        output,
        diagnostics,
    )
}

struct DeriveAgeFlags {
    key_file: PathBuf,
}

fn parse_derive_age_flags(
    args: Vec<OsString>,
) -> Result<ParsedSubcommand<DeriveAgeFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut key_file = None;
    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"key-file" => {
                key_file = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --key-file",
                    "--key-file path must not be empty",
                )?);
            }
            _ => return Err("unknown option"),
        }
    }
    let key_file = key_file.ok_or("missing required --key-file")?;
    Ok(ParsedSubcommand::Flags(DeriveAgeFlags { key_file }))
}

fn run_derive_age_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DeriveAgeEnvelope<'a> {
        method: &'static str,
        payload: DeriveAgePayload<'a>,
    }
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DeriveAgePayload<'a> {
        private_key: &'a str,
    }

    if args.is_empty() {
        return derive_age_cli(input, output, diagnostics);
    }
    let opts = match parse_derive_age_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(DERIVE_AGE_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => return write_usage_error(diagnostics, Some(message), DERIVE_AGE_USAGE),
    };
    let mut reader = InputReader::new(input);
    let private_key =
        match reader.read_secret_utf8_no_nul(&opts.key_file, MAX_AGE_KEY_BYTES, "AGE key file") {
            Ok(key) => key,
            Err(error) => {
                writeln!(diagnostics, "vole: {error}")?;
                return Ok(1);
            }
        };
    let mut envelope = Zeroizing::new(Vec::with_capacity(private_key.len() + 96));
    serde_json::to_writer(
        &mut *envelope,
        &DeriveAgeEnvelope {
            method: "deriveAgeRecipient",
            payload: DeriveAgePayload {
                private_key: &private_key,
            },
        },
    )
    .map_err(io::Error::other)?;
    drop(private_key);
    invoke_envelope_json("deriveAgeRecipient", envelope, output, diagnostics)
}

fn decrypt_age_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    invoke_json_cli(
        "decryptAge",
        MAX_DECRYPT_AGE_PAYLOAD_BYTES,
        input,
        output,
        diagnostics,
    )
}

struct DecryptAgeFlags {
    key_file: PathBuf,
    input_file: PathBuf,
    max_bytes: usize,
}

fn parse_decrypt_age_flags(
    args: Vec<OsString>,
) -> Result<ParsedSubcommand<DecryptAgeFlags>, &'static str> {
    let mut iter = args.into_iter();
    let mut key_file = None;
    let mut input_file = None;
    let mut max_bytes = MAX_AGE_PLAINTEXT_BYTES;
    while let Some(arg) = iter.next() {
        let Some((flag, inline)) = flag_parts(&arg).map_err(|e| e.0)? else {
            return Err("unexpected positional argument");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline)? {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("invalid --help value");
            }
            b"key-file" => {
                key_file = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for --key-file",
                    "--key-file path must not be empty",
                )?);
            }
            b"f" | b"input" => {
                input_file = Some(next_nonempty_path(
                    inline,
                    &mut iter,
                    "missing value for -f/--input",
                    "-f/--input path must not be empty",
                )?);
            }
            b"max-bytes" => {
                let value = next_utf8_flag_value(
                    inline,
                    &mut iter,
                    "missing value for --max-bytes",
                    "--max-bytes requires UTF-8",
                )?;
                max_bytes = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=MAX_AGE_PLAINTEXT_BYTES).contains(n))
                    .ok_or("--max-bytes must be an integer between 1 and 8388608")?;
            }
            _ => return Err("unknown option"),
        }
    }
    let key_file = key_file.ok_or("missing required --key-file")?;
    let input_file = input_file.ok_or("missing required -f/--input")?;
    ensure_single_stdin([key_file.as_path(), input_file.as_path()])?;
    Ok(ParsedSubcommand::Flags(DecryptAgeFlags {
        key_file,
        input_file,
        max_bytes,
    }))
}

fn run_decrypt_age_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DecryptAgeEnvelope<'a> {
        method: &'static str,
        payload: DecryptAgePayload<'a>,
    }
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DecryptAgePayload<'a> {
        private_key: &'a str,
        ciphertext_base64: &'a str,
        maximum_plaintext_bytes: usize,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DecryptAgeData<'a> {
        #[serde(borrow)]
        plaintext_base64: &'a serde_json::value::RawValue,
    }

    if args.is_empty() {
        return decrypt_age_cli(input, output, diagnostics);
    }
    let opts = match parse_decrypt_age_flags(args) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(DECRYPT_AGE_USAGE.as_bytes())?;
            return Ok(0);
        }
        Ok(ParsedSubcommand::Flags(opts)) => opts,
        Err(message) => return write_usage_error(diagnostics, Some(message), DECRYPT_AGE_USAGE),
    };
    let mut reader = InputReader::new(input);
    let private_key =
        match reader.read_secret_utf8_no_nul(&opts.key_file, MAX_AGE_KEY_BYTES, "AGE key file") {
            Ok(key) => key,
            Err(error) => {
                writeln!(diagnostics, "vole: {error}")?;
                return Ok(1);
            }
        };
    let ciphertext =
        match reader.read_bytes(&opts.input_file, MAX_AGE_CIPHERTEXT_BYTES, "AGE ciphertext") {
            Ok(bytes) => bytes,
            Err(error) => {
                writeln!(diagnostics, "vole: {error}")?;
                return Ok(1);
            }
        };
    let ciphertext_base64 = STANDARD.encode(&ciphertext);
    drop(ciphertext);
    let mut envelope = Zeroizing::new(Vec::with_capacity(
        private_key.len() + ciphertext_base64.len() + 128,
    ));
    serde_json::to_writer(
        &mut *envelope,
        &DecryptAgeEnvelope {
            method: "decryptAge",
            payload: DecryptAgePayload {
                private_key: &private_key,
                ciphertext_base64: &ciphertext_base64,
                maximum_plaintext_bytes: opts.max_bytes,
            },
        },
    )
    .map_err(io::Error::other)?;
    drop(private_key);
    drop(ciphertext_base64);

    let response_bytes = Zeroizing::new(invoke_owned_bytes(std::mem::take(&mut *envelope)));
    let response: RawInvokeResponse<'_> =
        serde_json::from_slice(&response_bytes).map_err(io::Error::other)?;
    if !response.success {
        writeln!(
            diagnostics,
            "vole: {}",
            response.error.as_deref().unwrap_or("decryptAge failed")
        )?;
        return Ok(1);
    }
    let data_raw = response
        .data
        .ok_or_else(|| io::Error::other("invalid decryptAge response"))?;
    let data: DecryptAgeData<'_> = serde_json::from_str(data_raw.get())
        .map_err(|_| io::Error::other("invalid decryptAge response"))?;
    let raw_b64 = data.plaintext_base64.get();
    if raw_b64.len() < 2 || !raw_b64.starts_with('"') || !raw_b64.ends_with('"') {
        return Err(io::Error::other("invalid decryptAge plaintextBase64"));
    }
    let plaintext = if raw_b64.as_bytes().contains(&b'\\') {
        let decoded_str = Zeroizing::new(
            serde_json::from_str::<String>(raw_b64)
                .map_err(|_| io::Error::other("invalid decryptAge plaintextBase64"))?,
        );
        Zeroizing::new(
            STANDARD
                .decode(decoded_str.as_bytes())
                .map_err(|_| io::Error::other("invalid decryptAge plaintextBase64"))?,
        )
    } else {
        Zeroizing::new(
            STANDARD
                .decode(&raw_b64.as_bytes()[1..raw_b64.len() - 1])
                .map_err(|_| io::Error::other("invalid decryptAge plaintextBase64"))?,
        )
    };
    output.write_all(&plaintext)?;
    Ok(0)
}

fn measure_delay_cli(
    data_dir: &str,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let limit = vole::invoke::MAX_MEASURE_DELAY_PAYLOAD_BYTES;
    let mut payload = Zeroizing::new(Vec::new());
    input.take(limit as u64 + 1).read_to_end(&mut payload)?;
    if payload.len() > limit {
        writeln!(diagnostics, "vole: measureDelay payload exceeds limit")?;
        return Ok(1);
    }
    let raw: &serde_json::value::RawValue = match serde_json::from_slice(&payload) {
        Ok(raw) => raw,
        Err(_) => {
            writeln!(diagnostics, "vole: invalid measureDelay JSON payload")?;
            return Ok(1);
        }
    };
    let init = call(json!({"method":"initialize","payload":{"dataDir": data_dir}}))
        .map_err(|error| io::Error::other(error.0))?;
    if init["success"] != true {
        writeln!(
            diagnostics,
            "vole: {}",
            init["error"].as_str().unwrap_or("initialize failed")
        )?;
        return Ok(1);
    }
    let mut envelope = Zeroizing::new(Vec::with_capacity(raw.get().len() + 48));
    envelope.extend_from_slice(br#"{"method":"measureDelay","payload":"#);
    envelope.extend_from_slice(raw.get().as_bytes());
    envelope.push(b'}');
    drop(payload);
    let bytes = Zeroizing::new(invoke_owned_bytes(std::mem::take(&mut *envelope)));
    let response: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if response["success"] == true {
        serde_json::to_writer(output, &response["data"]).map_err(io::Error::other)?;
        Ok(0)
    } else {
        writeln!(
            diagnostics,
            "vole: {}",
            response["error"].as_str().unwrap_or("measureDelay failed")
        )?;
        Ok(1)
    }
}

fn parse_measure_delay_args(
    mut args: impl Iterator<Item = OsString>,
) -> Result<ParsedSubcommand<String>, &'static str> {
    let mut data_dir: Option<OsString> = None;
    while let Some(arg) = args.next() {
        let Ok(Some((flag, inline))) = flag_parts(&arg) else {
            return Err("Usage: vole measure-delay -d <dir> < payload.json");
        };
        match flag {
            b"h" | b"help" => {
                if parse_help_flag(inline) == Ok(true) {
                    return Ok(ParsedSubcommand::Help);
                }
                return Err("Usage: vole measure-delay -d <dir> < payload.json");
            }
            b"d" if data_dir.is_none() => {
                let value = inline
                    .map(OsStr::to_owned)
                    .or_else(|| args.next())
                    .ok_or("Usage: vole measure-delay -d <dir> < payload.json")?;
                data_dir = Some(value);
            }
            _ => return Err("Usage: vole measure-delay -d <dir> < payload.json"),
        }
    }
    let Some(dir) = data_dir else {
        return Err("Usage: vole measure-delay -d <dir> < payload.json");
    };
    dir.into_string()
        .ok()
        .filter(|value| !value.is_empty())
        .map(ParsedSubcommand::Flags)
        .ok_or("vole: -d requires a non-empty UTF-8 directory path")
}

#[cfg(test)]
fn parse_measure_delay_data_dir(
    args: impl Iterator<Item = OsString>,
) -> Result<String, &'static str> {
    match parse_measure_delay_args(args)? {
        ParsedSubcommand::Flags(dir) => Ok(dir),
        ParsedSubcommand::Help => Err("Usage: vole measure-delay -d <dir> < payload.json"),
    }
}

fn run_measure_delay_subcommand(
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    match parse_measure_delay_args(args.into_iter()) {
        Ok(ParsedSubcommand::Help) => {
            output.write_all(MEASURE_DELAY_USAGE.as_bytes())?;
            Ok(0)
        }
        Ok(ParsedSubcommand::Flags(data_dir)) => {
            measure_delay_cli(&data_dir, input, output, diagnostics)
        }
        Err(message) => {
            writeln!(diagnostics, "{message}")?;
            Ok(2)
        }
    }
}

fn dispatch_subcommand(
    subcommand: &OsStr,
    args: Vec<OsString>,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Option<io::Result<u8>> {
    match subcommand.to_str()? {
        "version" => Some(run_version_subcommand(args, output, diagnostics)),
        "compose" => Some(run_compose_subcommand(args, input, output, diagnostics)),
        "explain-route" => Some(run_explain_route_subcommand(
            args,
            input,
            output,
            diagnostics,
        )),
        "validate-config" => Some(run_validate_config_subcommand(
            args,
            input,
            output,
            diagnostics,
        )),
        "test-http" => Some(run_test_http_subcommand(args, input, output, diagnostics)),
        "doctor" => Some(doctor::run_doctor_subcommand(args, output, diagnostics)),
        "generate-ca" => Some(run_generate_ca_subcommand(args, input, output, diagnostics)),
        "generate-age" => Some(run_generate_age_subcommand(args, output, diagnostics)),
        "derive-age" => Some(run_derive_age_subcommand(args, input, output, diagnostics)),
        "decrypt-age" => Some(run_decrypt_age_subcommand(args, input, output, diagnostics)),
        "measure-delay" => Some(run_measure_delay_subcommand(
            args,
            input,
            output,
            diagnostics,
        )),
        _ => None,
    }
}

fn is_subcommand(name: &str) -> bool {
    matches!(
        name,
        "version"
            | "compose"
            | "explain-route"
            | "validate-config"
            | "test-http"
            | "doctor"
            | "generate-ca"
            | "generate-age"
            | "derive-age"
            | "decrypt-age"
            | "measure-delay"
    )
}

pub(crate) fn entry() -> ExitCode {
    let mut output = io::stdout();
    let mut diagnostics = io::stderr();
    let mut args = std::env::args_os().skip(1).peekable();
    if args
        .peek()
        .and_then(|arg| arg.to_str())
        .is_some_and(is_subcommand)
    {
        let subcommand = args.next().expect("peeked subcommand");
        let rest: Vec<OsString> = args.collect();
        let code = dispatch_subcommand(
            &subcommand,
            rest,
            io::stdin().lock(),
            &mut output,
            &mut diagnostics,
        )
        .expect("known subcommand")
        .unwrap_or(1);
        return ExitCode::from(code);
    }
    let options = match Options::parse(args, None, None) {
        Ok(options) => options,
        Err(error) => {
            let _ = writeln!(diagnostics, "vole: {}", error.0);
            if let Ok(help) = call(json!({"method":"foreground","payload":{"action":"help"}})) {
                let _ = render(&help, &mut output, &mut diagnostics);
            }
            return ExitCode::from(2);
        }
    };
    match call(request(options)) {
        Ok(response) => {
            ExitCode::from(render(&response, &mut output, &mut diagnostics).unwrap_or(1))
        }
        Err(error) => {
            let _ = writeln!(diagnostics, "vole: {}", error.0);
            ExitCode::from(1)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &[&str]) -> Result<Options, CliError> {
        Options::parse(args.iter().map(OsString::from), None, None)
    }
    #[test]
    fn managed_http_file_is_passed_as_path_and_conflicts_with_raw_flags() {
        let options = parse(&[
            "-t",
            "-http-plugins-file",
            "private.json",
            "-http-ca",
            "ca.json",
        ])
        .unwrap();
        let request = request(options);
        assert_eq!(request["payload"]["httpPluginsPath"], "private.json");
        assert_eq!(request["payload"]["httpCaPath"], "ca.json");
        for extra in ["-http-config=raw.yaml", "-http-rewrite=false", "-http-mitm"] {
            assert!(parse(&["-http-plugins-file=private.json", extra]).is_err());
        }
        assert!(parse(&["-http-plugins-file=one", "-http-plugins-file=two"]).is_err());
    }
    #[test]
    fn controller_mark_flag_uses_go_integer_syntax_and_numeric_invoke_metadata() {
        for (input, expected) in [
            ("42", 42),
            ("0x2a", 42),
            ("0o52", 42),
            ("0b10_1010", 42),
            ("052", 42),
            ("0x_2a", 42),
            ("-1", -1),
            ("+0", 0),
        ] {
            let options = Options::parse(
                ["-t".into(), format!("-ext-ctl-routing-mark={input}").into()],
                None,
                None,
            )
            .unwrap();
            assert_eq!(
                request(options)["payload"]["externalControllerRoutingMark"],
                expected
            );
        }
        for invalid in ["08", "1__2", "0x", "9223372036854775808"] {
            assert!(
                Options::parse(
                    [
                        "-t".into(),
                        format!("-ext-ctl-routing-mark={invalid}").into()
                    ],
                    None,
                    None
                )
                .is_err()
            );
        }
    }
    #[test]
    fn unix_controller_flag_only_transports_the_explicit_text_value() {
        let options = Options::parse(["-ext-ctl-unix=/run/vole.sock".into()], None, None).unwrap();
        let value = request(options);
        assert_eq!(value["payload"]["externalControllerUnix"], "/run/vole.sock");
        assert!(Options::parse(["-ext-ctl-unix".into()], None, None).is_err());
    }

    #[test]
    fn dns_network_flag_transports_the_file_path_only_for_run_and_validate() {
        for arguments in [
            vec!["-dns-network", "state/dns.json"],
            vec!["-t", "--dns-network=state/dns.json"],
        ] {
            let value = request(parse(&arguments).unwrap());
            assert_eq!(value["payload"]["dnsNetworkPath"], "state/dns.json");
        }
        for action in ["-h", "-v"] {
            assert!(
                request(parse(&["-dns-network=missing", action]).unwrap())["payload"]
                    .get("dnsNetworkPath")
                    .is_none()
            );
        }
        assert!(parse(&["-dns-network"]).is_err());
    }

    #[test]
    fn supported_go_flag_spellings_and_priority() {
        for value in ["true", "T", "TRUE", "1", "t", "True"] {
            assert_eq!(
                parse(&[&format!("--t={value}")]).unwrap().mode,
                Mode::Validate
            );
        }
        for value in ["false", "F", "FALSE", "0", "f", "False"] {
            assert_eq!(parse(&[&format!("-t={value}")]).unwrap().mode, Mode::Run);
        }
        assert_eq!(parse(&["-t", "-v"]).unwrap().mode, Mode::Version);
        assert_eq!(
            parse(&["-v", "--v=false", "-t"]).unwrap().mode,
            Mode::Validate
        );
        assert_eq!(parse(&["-h", "-unknown"]).unwrap().mode, Mode::Help);
        assert!(parse(&["-unknown", "-h"]).is_err());
        assert_eq!(parse(&["positional", "-v"]).unwrap().mode, Mode::Run);
        assert_eq!(parse(&["--", "-v"]).unwrap().mode, Mode::Run);
    }
    #[test]
    fn requests_preserve_raw_options_and_empty_reset() {
        let req = request(parse(&["--d=relative-data", "-f", "-", "-t"]).unwrap());
        assert_eq!(
            req,
            json!({"method":"foreground","payload":{"action":"validate","dataDir":"relative-data","configPath":"-"}})
        );
        assert_eq!(
            request(parse(&["-d=", "-f="]).unwrap())["payload"]["dataDir"],
            ""
        );
        assert_eq!(
            request(parse(&["-v", "-f", "missing"]).unwrap()),
            json!({"method":"version","payload":{}})
        );
        assert!(
            request(parse(&[]).unwrap())["payload"]
                .get("dataDir")
                .is_none()
        );
    }
    #[test]
    fn invalid_flags_are_redacted() {
        for args in [
            vec!["-password=secret"],
            vec!["-t=secret"],
            vec!["-f"],
            vec!["---f"],
        ] {
            let error = parse(&args).unwrap_err();
            assert!(!error.0.contains("secret"));
        }
    }
    #[cfg(unix)]
    #[test]
    fn native_paths_are_transmitted_losslessly() {
        use std::os::unix::ffi::OsStringExt;
        let mut raw = b"-f=".to_vec();
        raw.push(255);
        let options = Options::parse([OsString::from_vec(raw)], None, None).unwrap();
        assert_eq!(
            request(options)["payload"]["configPath"],
            json!({"unixBytes":[255]})
        );
    }
    #[test]
    fn encoded_configuration_and_age_options_only_transport_text() {
        let options = parse(&[
            "-config",
            "c2VjcmV0",
            "--age-secret-key=private-fixture",
            "-t",
        ])
        .unwrap();
        assert!(!format!("{options:?}").contains("private-fixture"));
        assert!(!format!("{options:?}").contains("c2VjcmV0"));
        let value = request(options);
        assert_eq!(value["payload"]["configString"], "c2VjcmV0");
        assert_eq!(value["payload"]["ageSecretKey"], "private-fixture");
        assert_eq!(
            request(parse(&["-config=", "-t"]).unwrap())["payload"]["configString"],
            ""
        );
        assert_eq!(
            request(parse(&["-config=invalid", "-v"]).unwrap()),
            json!({"method":"version","payload":{}})
        );
    }
    #[test]
    fn controller_override_options_only_transport_specific_values() {
        let options = parse(&[
            "-ext-ctl=:9900",
            "--ext-ctl-tls",
            "localhost:9943",
            "-secret",
            "private-token",
            "-t",
        ])
        .unwrap();
        assert!(!format!("{options:?}").contains("private-token"));
        let value = request(options);
        assert_eq!(value["payload"]["externalController"], ":9900");
        assert_eq!(value["payload"]["externalControllerTls"], "localhost:9943");
        assert_eq!(value["payload"]["secret"], "private-token");
        assert_eq!(
            request(parse(&["-secret=", "-t"]).unwrap())["payload"]["secret"],
            ""
        );
    }
    #[test]
    fn result_streams_and_failure_status() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            render(
                &json!({"success":true,"data":{"output":"ok","diagnostics":"help"}}),
                &mut out,
                &mut err
            )
            .unwrap(),
            0
        );
        assert_eq!(out, b"ok");
        assert_eq!(err, b"help");
        assert_eq!(
            render(
                &json!({"success":false,"error":"failed"}),
                &mut out,
                &mut err
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn http_options_transport_ordered_native_paths_and_local_settings() {
        for option in ["-http-config=extra.yaml", "--http-config=extra.yaml"] {
            let value = request(parse(&[option, "-t"]).unwrap());
            assert_eq!(value["payload"]["httpConfigPaths"], json!(["extra.yaml"]));
        }
        let value = request(
            parse(&[
                "-http-config",
                "extra.yaml",
                "-http-config=other.yaml",
                "-http-mitm",
                "-http-mitm-exclude",
                "*.private.example",
                "-http-rewrite=false",
                "-http-ca",
                "private.json",
                "-t",
            ])
            .unwrap(),
        );
        assert_eq!(value["payload"]["httpCaPath"], "private.json");
        assert_eq!(
            value["payload"]["httpConfigPaths"],
            json!(["extra.yaml", "other.yaml"])
        );
        assert_eq!(
            value["payload"]["httpContext"],
            json!({
                "mitmEnabled": true, "excludeDomains": ["*.private.example"],
                "rewriteEnabled": false
            })
        );
        assert!(parse(&["-http-js=false", "-t"]).is_err());
        assert!(parse(&["-http-intercept-only", "-t"]).is_err());
        assert!(parse(&["-http-param=1:tag=1", "-t"]).is_err());
        assert_eq!(
            request(parse(&["-http-config", "extra.yaml", "-v"]).unwrap()),
            json!({"method":"version","payload":{}})
        );
    }

    #[test]
    fn explain_route_cli_evaluates_json_payload_and_rejects_invalid_host() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = explain_route_cli(
            br#"{"host":"sub.example.com","configYaml":"rules: ['DOMAIN-SUFFIX,example.com,DIRECT','MATCH,REJECT']"}"#.as_slice(),
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["host"], "sub.example.com");
        assert_eq!(parsed["ruleIndex"], 0);
        assert_eq!(parsed["path"], json!(["DIRECT"]));

        out.clear();
        err.clear();
        let bad = explain_route_cli(
            br#"{"host":"127.1","configYaml":"rules: ['MATCH,DIRECT']"}"#.as_slice(),
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(bad, 1);
        assert!(String::from_utf8_lossy(&err).contains("invalid route lookup host"));
        const {
            assert!(
                vole::invoke::MAX_EXPLAIN_ROUTE_PAYLOAD_BYTES
                    >= 6 * 2 * vole::config::MAX_CONFIG_BYTES + 256 * 1024
            );
        }
    }

    #[test]
    fn measure_delay_cli_parses_data_dir_and_rejects_invalid_payloads() {
        assert_eq!(
            parse_measure_delay_data_dir(["-d", "/etc/vole/core"].map(OsString::from).into_iter())
                .unwrap(),
            "/etc/vole/core"
        );
        assert_eq!(
            parse_measure_delay_data_dir(["-d=/etc/vole/core"].map(OsString::from).into_iter())
                .unwrap(),
            "/etc/vole/core"
        );
        assert!(parse_measure_delay_data_dir(std::iter::empty()).is_err());
        assert!(
            parse_measure_delay_data_dir(["-d", "/a", "extra"].map(OsString::from).into_iter())
                .is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = measure_delay_cli(
            dir_str,
            br#"{"configYamls":[],"timeout":5,"url":"https://www.gstatic.com/generate_204"}"#
                .as_slice(),
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("configYamls"));

        out.clear();
        err.clear();
        let code = measure_delay_cli(
            dir_str,
            br#"{"configYamls":["proxies:\n  - name: bad\n    type: http\n    server: 127.0.0.1\n    port: 1\n"],"timeout":1,"url":"http://127.0.0.1:1/generate_204"}"#
                .as_slice(),
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["results"].as_array().map(Vec::len), Some(1));
        assert_eq!(parsed["results"][0]["success"], Value::Bool(false));
        const {
            assert!(
                vole::invoke::MAX_MEASURE_DELAY_PAYLOAD_BYTES
                    >= 6 * 5 * vole::config::MAX_CONFIG_BYTES + 32 * 1024
            );
        }
    }

    #[test]
    fn validate_config_and_test_http_and_generate_ca_cli_subcommands() {
        let _http_lock = TEST_HTTP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let plugin = r#"
name: Example API
mitm:
  - api.example.com:8443
scripts:
  - name: add-header
    match: '^https://api\.example\.com:8443/v1/'
    type: request
    argument: 'tag=stable'
    source: |
      const params = new URLSearchParams($argument);
      const headers = Object.assign({}, $request.headers, {
        "x-tag": params.get("tag") || "",
        "x-js": "ok"
      });
      $done({ headers });
"#;
        let validate_payload = serde_json::to_vec(&json!({
            "configYaml": "rules:\n  - 'MATCH,DIRECT'\n",
            "httpConfigYaml": plugin,
            "httpContext": {"mitmEnabled": true, "rewriteEnabled": true}
        }))
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = validate_config_cli(validate_payload.as_slice(), &mut out, &mut err).unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let validated: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(validated["httpResourcesValidated"], Value::Bool(true));
        assert_eq!(validated["httpPlugins"][0]["name"], "Example API");
        assert_eq!(
            validated["httpPlugins"][0]["mitmHosts"],
            json!(["api.example.com:8443"])
        );
        assert_eq!(validated["httpPlugins"][0]["scriptCount"], 1);

        out.clear();
        err.clear();
        let test_payload = serde_json::to_vec(&json!({
            "httpConfigYaml": plugin,
            "httpContext": {"mitmEnabled": true, "rewriteEnabled": true},
            "url": "https://api.example.com:8443/v1/items",
            "executeScripts": true,
            "request": {"method": "GET", "headers": []}
        }))
        .unwrap();
        let code = test_http_cli(test_payload.as_slice(), &mut out, &mut err).unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let tested: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(tested["targetEligible"], Value::Bool(true));
        let headers = tested["stages"][0]["headers"].as_array().unwrap();
        assert!(headers.iter().any(|h| h == &json!(["x-tag", "stable"])));
        assert!(headers.iter().any(|h| h == &json!(["x-js", "ok"])));

        out.clear();
        err.clear();
        let ca_payload = br#"{"commonName":"Vole Test CA","validityDays":3650}"#;
        let code = generate_ca_cli(ca_payload.as_slice(), &mut out, &mut err).unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let ca: Value = serde_json::from_slice(&out).unwrap();
        assert!(
            ca["certificatePem"]
                .as_str()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        assert!(
            ca["privateKeyPem"]
                .as_str()
                .unwrap()
                .contains("BEGIN PRIVATE KEY")
        );
        assert!(!ca["certificateDerBase64"].as_str().unwrap().is_empty());

        out.clear();
        err.clear();
        let bad_ca = br#"{"validityDays":0}"#;
        assert_eq!(
            generate_ca_cli(bad_ca.as_slice(), &mut out, &mut err).unwrap(),
            1
        );
        assert!(String::from_utf8_lossy(&err).contains("validityDays"));
    }

    #[test]
    fn version_cli_outputs_version_and_default_user_agent_json() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = version_cli(&mut out, &mut err).unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert!(err.is_empty());
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(parsed["version"], version);
        assert_eq!(
            parsed["buildIdentity"],
            format!("Vole;engine=rust;coreVersion={version}")
        );
        assert_eq!(parsed["engine"], "rust");
        assert_eq!(
            parsed["defaultUserAgent"],
            format!("clash.meta/{version} mihomo/{version} vole/{version}")
        );

        let mut flag_out = Vec::new();
        let mut flag_err = Vec::new();
        assert_eq!(
            render(
                &json!({"success": true, "data": parsed}),
                &mut flag_out,
                &mut flag_err
            )
            .unwrap(),
            0
        );
        assert_eq!(
            String::from_utf8(flag_out).unwrap(),
            format!("Vole {version}\nVole;engine=rust;coreVersion={version}\n")
        );
        assert!(flag_err.is_empty());
    }

    fn run_sub(subcommand: &str, args: &[&str], stdin: &[u8]) -> (u8, Vec<u8>, Vec<u8>) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = dispatch_subcommand(
            OsStr::new(subcommand),
            args.iter().map(OsString::from).collect(),
            stdin,
            &mut out,
            &mut err,
        )
        .expect("known subcommand")
        .unwrap();
        (code, out, err)
    }

    #[test]
    fn all_subcommands_support_help_flag_and_exit_zero() {
        struct PanicReader;
        impl Read for PanicReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                panic!("help must not read stdin");
            }
        }

        let subcommands = [
            "version",
            "validate-config",
            "compose",
            "explain-route",
            "test-http",
            "doctor",
            "generate-ca",
            "generate-age",
            "derive-age",
            "decrypt-age",
            "measure-delay",
        ];
        for subcommand in subcommands {
            for flag in ["-h", "--help"] {
                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = dispatch_subcommand(
                    OsStr::new(subcommand),
                    vec![OsString::from(flag)],
                    PanicReader,
                    &mut out,
                    &mut err,
                )
                .expect("known subcommand")
                .unwrap();
                assert_eq!(
                    code,
                    0,
                    "{subcommand} {flag} failed: {}",
                    String::from_utf8_lossy(&err)
                );
                assert!(err.is_empty(), "{subcommand} {flag} wrote to stderr");
                let text = String::from_utf8(out).unwrap();
                assert!(
                    text.contains(&format!("vole {subcommand}")),
                    "{subcommand} {flag} usage missing subcommand name: {text}"
                );
            }
        }
    }

    #[test]
    fn validate_config_flag_mode_supports_files_standalone_plugins_scripts_and_context() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.yaml");
        fs::write(&config_path, "proxies: []\nrules:\n  - MATCH,DIRECT\n").unwrap();

        let script_url = "https://scripts.example.test/hook.js";
        let plugin_path = dir.path().join("plugin.yaml");
        fs::write(
            &plugin_path,
            format!(
                r#"
name: Remote Hook
mitm:
  - api.example.com
scripts:
  - name: inject-header
    match: '^https://api\.example\.com/v1/'
    type: request
    script-url: '{script_url}'
"#
            ),
        )
        .unwrap();
        let script_path = dir.path().join("hook.js");
        fs::write(
            &script_path,
            "$done({ headers: Object.assign({}, $request.headers, {'x-hook': 'yes'}) });\n",
        )
        .unwrap();

        let cfg = config_path.to_str().unwrap();
        let plugin = plugin_path.to_str().unwrap();
        let binding = format!("{script_url}={}", script_path.to_str().unwrap());

        // -f file validation
        let (code, out, err) = run_sub("validate-config", &["-f", cfg], b"");
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["httpResourcesValidated"], Value::Bool(true));
        assert_eq!(parsed["httpPlugins"], json!([]));

        // -f - reads stdin
        let (code, out, err) = run_sub(
            "validate-config",
            &["--config=-"],
            b"proxies: []\nrules:\n  - MATCH,DIRECT\n",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap()["httpResourcesValidated"],
            Value::Bool(true)
        );

        // Standalone plugin without -f using --allow-missing-scripts
        let (code, out, err) = run_sub(
            "validate-config",
            &["--http-config", plugin, "--allow-missing-scripts"],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["httpPlugins"][0]["name"], "Remote Hook");
        assert_eq!(
            parsed["httpPlugins"][0]["missingScriptUrls"],
            json!([script_url])
        );

        // Without --allow-missing-scripts and without --script, remote script-url fails
        let (code, _out, err) = run_sub("validate-config", &["--plugin", plugin], b"");
        assert_eq!(code, 1);
        assert!(!err.is_empty());

        // Standalone plugin + --script + --http-mitm + --http-mitm-exclude
        let (code, out, err) = run_sub(
            "validate-config",
            &[
                "--plugin",
                plugin,
                "--script",
                &binding,
                "--http-mitm",
                "--http-mitm-exclude",
                "*.excluded.example",
                "--http-rewrite=true",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["httpPlugins"][0]["id"], "plugin-1");
        assert_eq!(parsed["httpPlugins"][0]["missingScriptUrls"], json!([]));
        assert_eq!(parsed["httpPlugins"][0]["scriptUrls"], json!([script_url]));

        // Missing both -f and --http-config/--plugin exits 2
        let (code, out, err) = run_sub("validate-config", &["--http-mitm"], b"");
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(String::from_utf8_lossy(&err).contains("Usage: vole validate-config"));

        // Duplicate stdin exits 2
        let (code, _out, err) = run_sub("validate-config", &["-f", "-", "--plugin", "-"], b"");
        assert_eq!(code, 2);
        assert!(String::from_utf8_lossy(&err).contains("stdin"));

        // NUL byte or non-UTF-8 rejected with clean exit 1
        let bad_file = dir.path().join("nul.yaml");
        fs::write(&bad_file, b"rules:\n  - MATCH,DIRECT\0\n").unwrap();
        let (code, _out, err) =
            run_sub("validate-config", &["-f", bad_file.to_str().unwrap()], b"");
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("NUL"));

        let bad_utf8 = dir.path().join("bad-utf8.yaml");
        fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        let (code, _out, err) =
            run_sub("validate-config", &["-f", bad_utf8.to_str().unwrap()], b"");
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("UTF-8"));
    }

    #[test]
    fn compose_flag_mode_supports_standalone_overrides_order_check_and_legacy_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("my-profile.yaml");
        fs::write(
            &config_path,
            "proxies:\n  - name: Edge\n    type: direct\nrules:\n  - MATCH,Edge\n",
        )
        .unwrap();

        let g1 = dir.path().join("g1.js");
        let g2 = dir.path().join("g2.js");
        let p1 = dir.path().join("p1.js");
        let p2 = dir.path().join("p2.js");
        let throwing = dir.path().join("boom.js");

        fs::write(
            &g1,
            "function main(config, name) { config.rules.unshift('DOMAIN,g1-' + name + '.example,DIRECT'); return config; }\n",
        )
        .unwrap();
        fs::write(
            &g2,
            "function main(config) { config.rules.unshift('DOMAIN,g2.example,DIRECT'); return config; }\n",
        )
        .unwrap();
        fs::write(
            &p1,
            "function main(config) { config.rules.unshift('DOMAIN,p1.example,DIRECT'); return config; }\n",
        )
        .unwrap();
        fs::write(
            &p2,
            "function main(config) { config.rules.unshift('DOMAIN,p2.example,DIRECT'); return config; }\n",
        )
        .unwrap();
        fs::write(
            &throwing,
            "function main(config) { throw new Error('TOP_SECRET_EXCEPTION_TEXT'); }\n",
        )
        .unwrap();

        // Legacy JSON stdin mode (no args) still works unchanged
        let legacy_payload = serde_json::to_vec(&json!({
            "sourceYaml": "proxies:\n  - name: Edge\n    type: direct\nrules:\n  - MATCH,Edge\n",
            "profileName": "Legacy"
        }))
        .unwrap();
        let (code, out, err) = run_sub("compose", &[], &legacy_payload);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert!(String::from_utf8(out).unwrap().contains("MATCH,Edge"));

        // Standalone --override without -f injects built-in sample config & profileName "default"
        let (code, out, err) = run_sub("compose", &["--override", g1.to_str().unwrap()], b"");
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let yaml = String::from_utf8(out).unwrap();
        assert!(yaml.contains("DOMAIN,g1-default.example,DIRECT"), "{yaml}");
        assert!(yaml.contains("MATCH,PROXY"), "{yaml}");

        // Multi-override left-to-right order: g1 -> g2 -> p1 -> p2
        // Each script calls unshift(), so final rules order must be [p2, p1, g2, g1-my-profile, MATCH,Edge]
        let (code, out, err) = run_sub(
            "compose",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "--global-override",
                g1.to_str().unwrap(),
                "--global-override",
                g2.to_str().unwrap(),
                "--override",
                p1.to_str().unwrap(),
                "--override",
                p2.to_str().unwrap(),
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let composed_bytes = out.len();
        let parsed: vole::config::yaml::Value = vole::config::yaml::from_slice(&out).unwrap();
        let rules: Vec<&str> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(
            rules,
            vec![
                "DOMAIN,p2.example,DIRECT",
                "DOMAIN,p1.example,DIRECT",
                "DOMAIN,g2.example,DIRECT",
                "DOMAIN,g1-my-profile.example,DIRECT",
                "MATCH,Edge",
            ]
        );

        // --check outputs compact JSON with exact byte length and trailing newline
        let (code, out, err) = run_sub(
            "compose",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "--global-override",
                g1.to_str().unwrap(),
                "--global-override",
                g2.to_str().unwrap(),
                "--override",
                p1.to_str().unwrap(),
                "--override",
                p2.to_str().unwrap(),
                "--check",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{{\"ok\":true,\"bytes\":{composed_bytes}}}\n")
        );

        // Explicit --profile-name overrides file stem
        let (code, out, err) = run_sub(
            "compose",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "--profile-name",
                "CustomName",
                "--override",
                g1.to_str().unwrap(),
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("DOMAIN,g1-CustomName.example,DIRECT")
        );

        // Security contract: composeConfig must NEVER leak JS exception message text
        let (code, out, err) = run_sub("compose", &["--override", throwing.to_str().unwrap()], b"");
        assert_eq!(code, 1);
        assert!(out.is_empty());
        let stderr = String::from_utf8_lossy(&err);
        assert!(stderr.contains("override-1-boom"), "{stderr}");
        assert!(!stderr.contains("TOP_SECRET_EXCEPTION_TEXT"), "{stderr}");

        // Neither -f nor override exits 2
        let (code, _out, err) = run_sub("compose", &["--check"], b"");
        assert_eq!(code, 2);
        assert!(String::from_utf8_lossy(&err).contains("Usage: vole compose"));
    }

    #[test]
    fn explain_route_flag_mode_evaluates_file_stdin_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("route.yaml");
        fs::write(
            &config_path,
            "rules:\n  - DOMAIN-SUFFIX,example.com,REJECT\n  - MATCH,DIRECT\n",
        )
        .unwrap();

        let (code, out, err) = run_sub(
            "explain-route",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "--host",
                "api.example.com",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["host"], "api.example.com");
        assert_eq!(parsed["mode"], "rule");
        assert_eq!(parsed["ruleIndex"], 0);
        assert_eq!(parsed["path"], json!(["REJECT"]));

        // --mode direct overrides rule mode
        let (code, out, err) = run_sub(
            "explain-route",
            &[
                "--config",
                config_path.to_str().unwrap(),
                "--host",
                "api.example.com",
                "--mode",
                "direct",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["mode"], "direct");
        assert_eq!(parsed["path"], json!(["DIRECT"]));

        // -f - reads stdin
        let (code, out, err) = run_sub(
            "explain-route",
            &["-f", "-", "--host", "api.example.com"],
            b"rules:\n  - DOMAIN,api.example.com,DIRECT\n",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap()["path"],
            json!(["DIRECT"])
        );

        // Missing required flags / invalid mode exit 2
        assert_eq!(
            run_sub("explain-route", &["--host", "example.com"], b"").0,
            2
        );
        assert_eq!(
            run_sub("explain-route", &["-f", config_path.to_str().unwrap()], b"").0,
            2
        );
        assert_eq!(
            run_sub(
                "explain-route",
                &[
                    "-f",
                    config_path.to_str().unwrap(),
                    "--host",
                    "example.com",
                    "--mode",
                    "bogus",
                ],
                b"",
            )
            .0,
            2
        );
    }

    static TEST_HTTP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_http_flag_mode_supports_plugins_scripts_headers_bodies_and_context() {
        let _http_lock = TEST_HTTP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let req_script_url = "https://scripts.example.test/req.js";
        let resp_script_url = "https://scripts.example.test/resp.js";

        let plugin_path = dir.path().join("http.yaml");
        fs::write(
            &plugin_path,
            format!(
                r#"
name: CLI HTTP Test
mitm:
  - api.example.com:8443
scripts:
  - name: req-tag
    match: '^https://api\.example\.com:8443/v1/'
    type: request
    require-body: true
    script-url: '{req_script_url}'
  - name: resp-tag
    match: '^https://api\.example\.com:8443/v1/'
    type: response
    require-body: true
    script-url: '{resp_script_url}'
"#
            ),
        )
        .unwrap();

        let req_js = dir.path().join("req.js");
        fs::write(
            &req_js,
            r#"
const headers = Object.assign({}, $request.headers, { "x-from-req": $request.headers["X-In"] || "none" });
$done({ headers, body: ($request.body || "") + ":req" });
"#,
        )
        .unwrap();
        let resp_js = dir.path().join("resp.js");
        fs::write(
            &resp_js,
            r#"
const headers = Object.assign({}, $response.headers, { "x-from-resp": "ok" });
$done({ headers, body: ($response.body || "") + ":resp" });
"#,
        )
        .unwrap();
        let req_body = dir.path().join("req.txt");
        fs::write(&req_body, b"hello").unwrap();
        let resp_body = dir.path().join("resp.txt");
        fs::write(&resp_body, b"world").unwrap();

        let req_binding = format!("{req_script_url}={}", req_js.to_str().unwrap());
        let resp_binding = format!("{resp_script_url}={}", resp_js.to_str().unwrap());

        // Auto-injects default GET request when --execute-scripts is set with no request flags
        let (code, out, err) = run_sub(
            "test-http",
            &[
                "--http-config",
                plugin_path.to_str().unwrap(),
                "--script",
                &req_binding,
                "--script",
                &resp_binding,
                "--url",
                "https://api.example.com:8443/v1/items",
                "--http-mitm",
                "--execute-scripts",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["targetEligible"], Value::Bool(true));
        assert_eq!(parsed["stages"][0]["scripts"][0]["outcome"], "modify");
        let headers = parsed["stages"][0]["headers"].as_array().unwrap();
        assert!(headers.iter().any(|h| h == &json!(["x-from-req", "none"])));

        // Full request + response sample evaluation with headers & bodies
        let (code, out, err) = run_sub(
            "test-http",
            &[
                "--plugin",
                plugin_path.to_str().unwrap(),
                "--script",
                &req_binding,
                "--script",
                &resp_binding,
                "--url",
                "https://api.example.com:8443/v1/items",
                "--method",
                "POST",
                "--header",
                "Content-Type: text/plain",
                "--header",
                "  X-In :  a:b  ",
                "--request-body",
                req_body.to_str().unwrap(),
                "--response-status",
                "200",
                "--response-header",
                "Content-Type: text/plain",
                "--response-body",
                resp_body.to_str().unwrap(),
                "--http-mitm",
                "--http-mitm-exclude",
                "other.example.com",
                "--http-rewrite=true",
                "--execute-scripts",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["targetMethod"], "POST");
        assert_eq!(
            parsed["stages"][0]["bodyBase64"],
            STANDARD.encode("hello:req")
        );
        let req_headers = parsed["stages"][0]["headers"].as_array().unwrap();
        assert!(
            req_headers
                .iter()
                .any(|h| h == &json!(["x-from-req", "a:b"]))
        );
        assert_eq!(parsed["stages"][1]["status"], 200);
        assert_eq!(
            parsed["stages"][1]["bodyBase64"],
            STANDARD.encode("world:resp")
        );
        let resp_headers = parsed["stages"][1]["headers"].as_array().unwrap();
        assert!(
            resp_headers
                .iter()
                .any(|h| h == &json!(["x-from-resp", "ok"]))
        );

        // Validation errors exit 2
        assert_eq!(
            run_sub(
                "test-http",
                &[
                    "--plugin",
                    plugin_path.to_str().unwrap(),
                    "--url",
                    "https://api.example.com:8443/v1/items",
                    "--response-body",
                    resp_body.to_str().unwrap(),
                ],
                b"",
            )
            .0,
            2
        );
        assert_eq!(
            run_sub(
                "test-http",
                &[
                    "--plugin",
                    plugin_path.to_str().unwrap(),
                    "--url",
                    "https://api.example.com:8443/v1/items",
                    "--response-status",
                    "99",
                ],
                b"",
            )
            .0,
            2
        );
        assert_eq!(
            run_sub(
                "test-http",
                &[
                    "--plugin",
                    plugin_path.to_str().unwrap(),
                    "--url",
                    "https://api.example.com:8443/v1/items",
                    "--header",
                    ": missing-name",
                ],
                b"",
            )
            .0,
            2
        );
    }

    #[test]
    fn generate_ca_flag_mode_avoids_stdin_and_supports_options() {
        struct PanicReader;
        impl Read for PanicReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                panic!("generate-ca flag mode must not read stdin");
            }
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = dispatch_subcommand(
            OsStr::new("generate-ca"),
            ["--common-name", "Vole CLI CA", "--validity-days", "365"]
                .map(OsString::from)
                .to_vec(),
            PanicReader,
            &mut out,
            &mut err,
        )
        .unwrap()
        .unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let ca: Value = serde_json::from_slice(&out).unwrap();
        assert!(
            ca["certificatePem"]
                .as_str()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        assert!(
            ca["privateKeyPem"]
                .as_str()
                .unwrap()
                .contains("BEGIN PRIVATE KEY")
        );
        assert_eq!(
            ca["expiresAt"].as_i64().unwrap() - ca["createdAt"].as_i64().unwrap(),
            365 * 86_400
        );

        let (code, _out, err) = run_sub("generate-ca", &["--validity-days", "0"], b"");
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&err).contains("validityDays"));

        let (code, _out, _err) = run_sub("generate-ca", &["--validity-days", "not-a-number"], b"");
        assert_eq!(code, 2);
    }

    #[test]
    fn age_subcommands_round_trip_in_json_and_flag_modes() {
        struct PanicReader;
        impl Read for PanicReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                panic!("generate-age must not read stdin");
            }
        }

        // 1. generate-age without reading stdin
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = dispatch_subcommand(
            OsStr::new("generate-age"),
            Vec::new(),
            PanicReader,
            &mut out,
            &mut err,
        )
        .unwrap()
        .unwrap();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let generated: Value = serde_json::from_slice(&out).unwrap();
        let private_key = generated["privateKey"].as_str().unwrap().to_owned();
        let recipient = generated["recipient"].as_str().unwrap().to_owned();
        assert!(private_key.starts_with("AGE-SECRET-KEY-1"));
        assert!(recipient.starts_with("age1"));

        // Reject extra arguments on generate-age
        assert_eq!(run_sub("generate-age", &["--unknown"], b"").0, 2);

        // 2. derive-age JSON stdin mode
        let derive_payload = serde_json::to_vec(&json!({ "privateKey": private_key })).unwrap();
        let (code, out, err) = run_sub("derive-age", &[], &derive_payload);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap(),
            json!({ "recipient": recipient })
        );

        // 3. derive-age --key-file (file & stdin)
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("identity.key");
        fs::write(&key_path, format!("{private_key}\n")).unwrap();
        let (code, out, err) = run_sub(
            "derive-age",
            &["--key-file", key_path.to_str().unwrap()],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap(),
            json!({ "recipient": recipient })
        );

        let (code, out, err) = run_sub("derive-age", &["--key-file", "-"], private_key.as_bytes());
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap(),
            json!({ "recipient": recipient })
        );

        // Never accept raw private key on argv
        assert_eq!(
            run_sub("derive-age", &["--private-key", &private_key], b"").0,
            2
        );

        // 4. Encrypt real payload with age crate
        #[allow(deprecated)]
        let parsed_recipient: age::x25519::Recipient = recipient.parse().unwrap();
        let plaintext = b"# Vole AGE CLI test\nproxies: []\nrules:\n  - MATCH,DIRECT\n\x00\x01\x02";
        let mut ciphertext = Vec::new();
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&parsed_recipient as _)).unwrap();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        writer.write_all(plaintext).unwrap();
        writer.finish().unwrap();

        let cipher_path = dir.path().join("secret.age");
        fs::write(&cipher_path, &ciphertext).unwrap();

        // 5. decrypt-age JSON stdin mode
        let decrypt_payload = serde_json::to_vec(&json!({
            "privateKey": private_key,
            "ciphertextBase64": STANDARD.encode(&ciphertext),
            "maximumPlaintextBytes": plaintext.len(),
        }))
        .unwrap();
        let (code, out, err) = run_sub("decrypt-age", &[], &decrypt_payload);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap(),
            json!({ "plaintextBase64": STANDARD.encode(plaintext) })
        );

        // 6. decrypt-age flag mode outputs raw plaintext bytes
        let (code, out, err) = run_sub(
            "decrypt-age",
            &[
                "--key-file",
                key_path.to_str().unwrap(),
                "-f",
                cipher_path.to_str().unwrap(),
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(out, plaintext);

        // decrypt-age reading ciphertext from stdin (-f -)
        let (code, out, err) = run_sub(
            "decrypt-age",
            &["--key-file", key_path.to_str().unwrap(), "--input", "-"],
            &ciphertext,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(out, plaintext);

        // decrypt-age reading key from stdin (--key-file -) and ciphertext from file
        let (code, out, err) = run_sub(
            "decrypt-age",
            &["--key-file", "-", "-f", cipher_path.to_str().unwrap()],
            private_key.as_bytes(),
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(out, plaintext);

        // Reject both --key-file - and -f -
        assert_eq!(
            run_sub("decrypt-age", &["--key-file", "-", "-f", "-"], b"").0,
            2
        );

        // --max-bytes enforcement (runtime limit -> exit 1; invalid range -> exit 2)
        let small = (plaintext.len() - 1).to_string();
        let (code, out, err) = run_sub(
            "decrypt-age",
            &[
                "--key-file",
                key_path.to_str().unwrap(),
                "-f",
                cipher_path.to_str().unwrap(),
                "--max-bytes",
                &small,
            ],
            b"",
        );
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(!err.is_empty());

        for bad_max in ["0", "8388609", "abc"] {
            assert_eq!(
                run_sub(
                    "decrypt-age",
                    &[
                        "--key-file",
                        key_path.to_str().unwrap(),
                        "-f",
                        cipher_path.to_str().unwrap(),
                        "--max-bytes",
                        bad_max,
                    ],
                    b"",
                )
                .0,
                2
            );
        }
    }

    #[test]
    fn log_format_flag_transports_normalized_value_and_rejects_invalid() {
        for (arg, expected) in [
            ("-log-format=json", "json"),
            ("--log-format=JSON", "json"),
            ("-log-format=text", "text"),
        ] {
            let value = request(parse(&[arg, "-t"]).unwrap());
            assert_eq!(value["payload"]["logFormat"], expected);
        }
        let value = request(parse(&["--log-format", "json"]).unwrap());
        assert_eq!(value["payload"]["logFormat"], "json");
        assert!(
            request(parse(&[]).unwrap())["payload"]
                .get("logFormat")
                .is_none()
        );
        assert!(parse(&["--log-format"]).is_err());
        assert!(parse(&["--log-format=yaml"]).is_err());
        assert_eq!(
            request(parse(&["--log-format=json", "-v"]).unwrap()),
            json!({"method": "version", "payload": {}})
        );
    }

    #[test]
    fn error_format_json_emits_structured_stderr_envelope_across_subcommands() {
        let _http_lock = TEST_HTTP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let bad_cfg = dir.path().join("bad.yaml");
        fs::write(&bad_cfg, "rules: ['MATCH,NoSuchTarget']\n").unwrap();
        let bad_js = dir.path().join("bad.js");
        fs::write(&bad_js, "function main() { throw new Error('secret'); }\n").unwrap();
        let bad_plugin = dir.path().join("bad-plugin.yaml");
        fs::write(
            &bad_plugin,
            "rewrites: [{match: '[unterminated', action: reject}]\n",
        )
        .unwrap();

        // 1. validate-config validation error -> exit 1 JSON on stderr, empty stdout
        let (code, out, err) = run_sub(
            "validate-config",
            &["-f", bad_cfg.to_str().unwrap(), "--error-format", "json"],
            b"",
        );
        assert_eq!(code, 1);
        assert!(out.is_empty());
        let parsed: Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(parsed["ok"], Value::Bool(false));
        assert_eq!(parsed["code"], "validation_error");
        assert!(!parsed["error"].as_str().unwrap().is_empty());

        // 2. validate-config usage error -> exit 2 JSON on stderr
        let (code, out, err) = run_sub(
            "validate-config",
            &["--http-mitm", "--error-format=json"],
            b"",
        );
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let parsed: Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(parsed["ok"], Value::Bool(false));
        assert_eq!(parsed["code"], "usage_error");

        // 3. compose execution error -> exit 1 JSON on stderr, still redacts JS exception
        let (code, out, err) = run_sub(
            "compose",
            &[
                "--override",
                bad_js.to_str().unwrap(),
                "--error-format=json",
            ],
            b"",
        );
        assert_eq!(code, 1);
        assert!(out.is_empty());
        let parsed: Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(parsed["ok"], Value::Bool(false));
        assert_eq!(parsed["code"], "compose_error");
        assert!(!parsed["error"].as_str().unwrap().contains("secret"));

        // 4. explain-route execution error (invalid host) -> exit 1 JSON on stderr
        let (code, out, err) = run_sub(
            "explain-route",
            &[
                "-f",
                bad_cfg.to_str().unwrap(),
                "--host",
                "127.1",
                "--error-format",
                "json",
            ],
            b"",
        );
        assert_eq!(code, 1);
        assert!(out.is_empty());
        let parsed: Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(parsed["ok"], Value::Bool(false));
        assert_eq!(parsed["code"], "explain_error");

        // 5. test-http execution error -> exit 1 JSON on stderr
        let (code, out, err) = run_sub(
            "test-http",
            &[
                "--plugin",
                bad_plugin.to_str().unwrap(),
                "--url",
                "https://example.com/",
                "--error-format",
                "json",
            ],
            b"",
        );
        assert_eq!(code, 1);
        assert!(out.is_empty());
        let parsed: Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(parsed["ok"], Value::Bool(false));
        assert_eq!(parsed["code"], "http_test_error");

        // Invalid --error-format value exits 2
        assert_eq!(
            run_sub("validate-config", &["--error-format", "xml"], b"").0,
            2
        );
    }

    #[test]
    fn explain_route_flag_mode_supports_data_dir_and_disabled_indices() {
        let dir = tempfile::tempdir().unwrap();
        let geodata_dir = dir.path().join("geodata");
        fs::create_dir_all(&geodata_dir).unwrap();

        // Minimal protobuf GeoSite DAT: code="cn", Domain suffix "cn.example"
        fn varint(mut v: u64) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let mut b = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    return out;
                }
            }
        }
        fn field_bytes(field: u32, payload: &[u8]) -> Vec<u8> {
            let mut out = varint((u64::from(field) << 3) | 2);
            out.extend(varint(payload.len() as u64));
            out.extend_from_slice(payload);
            out
        }
        let mut dom = varint(1 << 3);
        dom.extend(varint(2)); // Domain suffix
        dom.extend(field_bytes(2, b"cn.example"));
        let mut site = field_bytes(1, b"cn");
        site.extend(field_bytes(2, &dom));
        let geosite_dat = field_bytes(1, &site);
        fs::write(geodata_dir.join("geosite.dat"), geosite_dat).unwrap();

        let config_path = dir.path().join("rules.yaml");
        fs::write(
            &config_path,
            "rules:\n  - DOMAIN,skip.cn.example,REJECT\n  - GEOSITE,cn,DIRECT\n  - MATCH,REJECT\n",
        )
        .unwrap();

        // Without -d, GEOSITE stops at external
        let (code, out, err) = run_sub(
            "explain-route",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "--host",
                "sub.cn.example",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap()["reason"],
            "external"
        );

        // With -d, GEOSITE resolves locally from cached geosite.dat
        let (code, out, err) = run_sub(
            "explain-route",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "-d",
                dir.path().to_str().unwrap(),
                "--host",
                "sub.cn.example",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ruleIndex"], 1);
        assert_eq!(parsed["path"], json!(["DIRECT"]));
        assert!(parsed.get("reason").is_none());

        // --disabled 0 skips rule 0 so skip.cn.example falls through to GEOSITE,cn -> DIRECT
        let (code, out, err) = run_sub(
            "explain-route",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "-d",
                dir.path().to_str().unwrap(),
                "--host",
                "skip.cn.example",
                "--disabled",
                "0",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ruleIndex"], 1);
        assert_eq!(parsed["path"], json!(["DIRECT"]));

        // --disabled 0,1 skips both rule 0 and rule 1 -> MATCH,REJECT
        let (code, out, err) = run_sub(
            "explain-route",
            &[
                "-f",
                config_path.to_str().unwrap(),
                "--host",
                "skip.cn.example",
                "--disabled",
                "0,1",
            ],
            b"",
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ruleIndex"], 2);
        assert_eq!(parsed["path"], json!(["REJECT"]));

        // Invalid --disabled or -d - exits 2
        for bad in ["", "0,,1", "-1", "abc", "0,"] {
            assert_eq!(
                run_sub(
                    "explain-route",
                    &[
                        "-f",
                        config_path.to_str().unwrap(),
                        "--host",
                        "example.com",
                        "--disabled",
                        bad,
                    ],
                    b"",
                )
                .0,
                2
            );
        }
        assert_eq!(
            run_sub(
                "explain-route",
                &[
                    "-f",
                    config_path.to_str().unwrap(),
                    "-d",
                    "-",
                    "--host",
                    "example.com",
                ],
                b"",
            )
            .0,
            2
        );
    }
}
