//! CLI adapter: arguments -> Invoke request -> output and exit status.
use serde_json::{Value, json};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    path::PathBuf,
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

fn compose_cli(
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let limit = vole::invoke::MAX_COMPOSE_PAYLOAD_BYTES;
    let mut payload = zeroize::Zeroizing::new(Vec::new());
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
    let mut envelope = Vec::with_capacity(raw.get().len() + 48);
    envelope.extend_from_slice(br#"{"method":"composeConfig","payload":"#);
    envelope.extend_from_slice(raw.get().as_bytes());
    envelope.push(b'}');
    drop(payload);
    let bytes = zeroize::Zeroizing::new(invoke_owned_bytes(envelope));
    let response: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if response["success"] == true {
        let yaml = response["data"]["configYaml"]
            .as_str()
            .ok_or_else(|| io::Error::other("invalid composeConfig response"))?;
        output.write_all(yaml.as_bytes())?;
        Ok(0)
    } else {
        writeln!(
            diagnostics,
            "vole: {}",
            response["error"].as_str().unwrap_or("composeConfig failed")
        )?;
        Ok(1)
    }
}

fn invoke_json_cli(
    method: &str,
    limit: usize,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    #[derive(serde::Deserialize)]
    struct RawResponse<'a> {
        success: bool,
        #[serde(default, borrow)]
        data: Option<&'a serde_json::value::RawValue>,
        #[serde(default)]
        error: Option<String>,
    }
    let mut payload = zeroize::Zeroizing::new(Vec::new());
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
    let mut envelope =
        zeroize::Zeroizing::new(Vec::with_capacity(raw.get().len() + method.len() + 32));
    envelope.extend_from_slice(br#"{"method":""#);
    envelope.extend_from_slice(method.as_bytes());
    envelope.extend_from_slice(br#"","payload":"#);
    envelope.extend_from_slice(raw.get().as_bytes());
    envelope.push(b'}');
    drop(payload);
    let bytes = zeroize::Zeroizing::new(invoke_owned_bytes(std::mem::take(&mut *envelope)));
    let response: RawResponse<'_> = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if response.success {
        let data = response
            .data
            .ok_or_else(|| io::Error::other(format!("invalid {method} response")))?;
        output.write_all(data.get().as_bytes())?;
        Ok(0)
    } else {
        writeln!(
            diagnostics,
            "vole: {}",
            response.error.as_deref().unwrap_or("Invoke failed")
        )?;
        Ok(1)
    }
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

fn measure_delay_cli(
    data_dir: &str,
    input: impl Read,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<u8> {
    let limit = vole::invoke::MAX_MEASURE_DELAY_PAYLOAD_BYTES;
    let mut payload = zeroize::Zeroizing::new(Vec::new());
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
    let mut envelope = Vec::with_capacity(raw.get().len() + 48);
    envelope.extend_from_slice(br#"{"method":"measureDelay","payload":"#);
    envelope.extend_from_slice(raw.get().as_bytes());
    envelope.push(b'}');
    drop(payload);
    let bytes = zeroize::Zeroizing::new(invoke_owned_bytes(envelope));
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

fn parse_measure_delay_data_dir(
    mut args: impl Iterator<Item = OsString>,
) -> Result<String, &'static str> {
    let mut data_dir: Option<OsString> = None;
    while let Some(arg) = args.next() {
        let Ok(Some((flag, inline))) = flag_parts(&arg) else {
            return Err("Usage: vole measure-delay -d <dir> < payload.json");
        };
        if flag != b"d" || data_dir.is_some() {
            return Err("Usage: vole measure-delay -d <dir> < payload.json");
        }
        let value = inline
            .map(OsStr::to_owned)
            .or_else(|| args.next())
            .ok_or("Usage: vole measure-delay -d <dir> < payload.json")?;
        data_dir = Some(value);
    }
    let Some(dir) = data_dir else {
        return Err("Usage: vole measure-delay -d <dir> < payload.json");
    };
    dir.into_string()
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or("vole: -d requires a non-empty UTF-8 directory path")
}

pub(crate) fn entry() -> ExitCode {
    let mut output = io::stdout();
    let mut diagnostics = io::stderr();
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|arg| arg == "version") {
        args.next();
        if args.next().is_some() {
            let _ = writeln!(diagnostics, "Usage: vole version");
            return ExitCode::from(2);
        }
        return ExitCode::from(version_cli(&mut output, &mut diagnostics).unwrap_or(1));
    }
    if args.peek().is_some_and(|arg| arg == "compose") {
        args.next();
        if args.next().is_some() {
            let _ = writeln!(diagnostics, "Usage: vole compose < payload.json");
            return ExitCode::from(2);
        }
        return ExitCode::from(
            compose_cli(io::stdin().lock(), &mut output, &mut diagnostics).unwrap_or(1),
        );
    }
    if args.peek().is_some_and(|arg| arg == "explain-route") {
        args.next();
        if args.next().is_some() {
            let _ = writeln!(diagnostics, "Usage: vole explain-route < payload.json");
            return ExitCode::from(2);
        }
        return ExitCode::from(
            explain_route_cli(io::stdin().lock(), &mut output, &mut diagnostics).unwrap_or(1),
        );
    }
    if args.peek().is_some_and(|arg| arg == "validate-config") {
        args.next();
        if args.next().is_some() {
            let _ = writeln!(diagnostics, "Usage: vole validate-config < payload.json");
            return ExitCode::from(2);
        }
        return ExitCode::from(
            validate_config_cli(io::stdin().lock(), &mut output, &mut diagnostics).unwrap_or(1),
        );
    }
    if args.peek().is_some_and(|arg| arg == "test-http") {
        args.next();
        if args.next().is_some() {
            let _ = writeln!(diagnostics, "Usage: vole test-http < payload.json");
            return ExitCode::from(2);
        }
        return ExitCode::from(
            test_http_cli(io::stdin().lock(), &mut output, &mut diagnostics).unwrap_or(1),
        );
    }
    if args.peek().is_some_and(|arg| arg == "generate-ca") {
        args.next();
        if args.next().is_some() {
            let _ = writeln!(diagnostics, "Usage: vole generate-ca < payload.json");
            return ExitCode::from(2);
        }
        return ExitCode::from(
            generate_ca_cli(io::stdin().lock(), &mut output, &mut diagnostics).unwrap_or(1),
        );
    }
    if args.peek().is_some_and(|arg| arg == "measure-delay") {
        args.next();
        let data_dir = match parse_measure_delay_data_dir(args) {
            Ok(dir) => dir,
            Err(message) => {
                let _ = writeln!(diagnostics, "{message}");
                return ExitCode::from(2);
            }
        };
        return ExitCode::from(
            measure_delay_cli(&data_dir, io::stdin().lock(), &mut output, &mut diagnostics)
                .unwrap_or(1),
        );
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
}
