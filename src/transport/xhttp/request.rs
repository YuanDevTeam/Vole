use std::io;

use http::{HeaderValue, Request, Uri};
use rand::RngExt as _;

use crate::config::xhttp::{DataPlacement, MetaPlacement, PaddingPlacement, XHttpPadding};

pub(super) const MAX_REQUEST_BYTES: usize = crate::limits::XHTTP_REQUEST_BYTES;
pub(super) const MAX_REQUEST_HEADERS: usize = crate::limits::XHTTP_REQUEST_HEADERS;

pub(super) fn request_size(request: &Request<()>) -> usize {
    request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 32)
        .sum::<usize>()
        + request.uri().to_string().len()
        + 128
}

pub(super) fn check_size(request: &Request<()>) -> io::Result<()> {
    if request_size(request) > MAX_REQUEST_BYTES || request.headers().len() > MAX_REQUEST_HEADERS {
        Err(invalid_request())
    } else {
        Ok(())
    }
}

pub(super) fn packet_payload(
    mut request: Request<()>,
    data: &bytes::Bytes,
    placement: &DataPlacement,
) -> io::Result<(Request<()>, bytes::Bytes, usize)> {
    use base64::Engine as _;
    let DataPlacement::Chunks { key, cookie, size } = placement else {
        return Ok((request, data.clone(), data.len()));
    };
    let base = request_size(&request);
    let fits = |raw: usize| {
        let encoded = (raw * 4).div_ceil(3);
        let chunks = encoded.div_ceil(size.min);
        let extra = encoded + chunks * (key.len() + 10 + if *cookie { 0 } else { 32 }) + 32;
        let fields = if *cookie { 1 } else { chunks };
        base + extra <= MAX_REQUEST_BYTES && request.headers().len() + fields <= MAX_REQUEST_HEADERS
    };
    let (mut low, mut high) = (0, data.len());
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    if low == 0 {
        return Err(invalid_request());
    }
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data[..low]);
    let mut remaining = encoded.as_str();
    let mut index = 0;
    while !remaining.is_empty() {
        let count = size.sample().min(remaining.len());
        let (chunk, rest) = remaining.split_at(count);
        remaining = rest;
        if *cookie {
            append_cookie(&mut request, &format!("{key}_{index}"), chunk)?;
        } else {
            let name = format!("{key}-{index}")
                .parse::<http::HeaderName>()
                .map_err(|_| invalid_request())?;
            request.headers_mut().insert(name, header_value(chunk)?);
        }
        index += 1;
    }
    check_size(&request)?;
    Ok((request, bytes::Bytes::new(), low))
}

pub(super) fn apply_metadata(
    request: &mut Request<()>,
    placement: &MetaPlacement,
    value: &str,
) -> io::Result<()> {
    match placement {
        MetaPlacement::Path => {
            let path = request.uri().path();
            let path = format!(
                "{}{value}{}",
                if path.ends_with('/') {
                    path.to_owned()
                } else {
                    format!("{path}/")
                },
                request
                    .uri()
                    .query()
                    .map_or(String::new(), |query| format!("?{query}"))
            );
            let mut parts = request.uri().clone().into_parts();
            parts.path_and_query = Some(path.parse().map_err(|_| invalid_request())?);
            *request.uri_mut() = Uri::from_parts(parts).map_err(|_| invalid_request())?;
        }
        MetaPlacement::Query(key) => append_query(request, key, value)?,
        MetaPlacement::Header(key) => {
            request
                .headers_mut()
                .insert(key.clone(), header_value(value)?);
        }
        MetaPlacement::Cookie(key) => append_cookie(request, key, value)?,
    }
    Ok(())
}

fn append_query(request: &mut Request<()>, key: &str, value: &str) -> io::Result<()> {
    let mut parts = request.uri().clone().into_parts();
    let path = request.uri().path_and_query().unwrap().as_str();
    let separator = if request.uri().query().is_some() {
        '&'
    } else {
        '?'
    };
    parts.path_and_query = Some(
        format!("{path}{separator}{key}={value}")
            .parse()
            .map_err(|_| invalid_request())?,
    );
    *request.uri_mut() = Uri::from_parts(parts).map_err(|_| invalid_request())?;
    Ok(())
}

pub(super) fn apply_default_headers(headers: &mut http::HeaderMap) {
    let browser: &'static str = match headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
    {
        None | Some("chrome") => "chrome",
        Some("firefox") => "firefox",
        Some("safari") => "safari",
        Some("edge") => "edge",
        Some("curl") => "curl",
        Some("golang") => "golang",
        Some(_) => return,
    };
    let set_if_missing =
        |headers: &mut http::HeaderMap, name: http::header::HeaderName, value: &'static str| {
            if !headers.contains_key(&name) {
                headers.insert(name, http::HeaderValue::from_static(value));
            }
        };
    let profile = browser_headers();
    match browser {
        "chrome" => {
            headers.insert(
                http::header::HeaderName::from_static("sec-ch-ua"),
                profile.chrome_uach.clone(),
            );
            headers.insert(
                http::header::HeaderName::from_static("sec-ch-ua-mobile"),
                http::HeaderValue::from_static("?0"),
            );
            headers.insert(
                http::header::HeaderName::from_static("sec-ch-ua-platform"),
                http::HeaderValue::from_static("\"Windows\""),
            );
            headers.insert(
                http::header::HeaderName::from_static("dnt"),
                http::HeaderValue::from_static("1"),
            );
            headers.insert(http::header::USER_AGENT, profile.chrome_ua.clone());
            headers.insert(
                http::header::ACCEPT_LANGUAGE,
                http::HeaderValue::from_static("en-US,en;q=0.9"),
            );
        }
        "edge" => {
            headers.insert(
                http::header::HeaderName::from_static("sec-ch-ua"),
                profile.edge_uach.clone(),
            );
            headers.insert(
                http::header::HeaderName::from_static("sec-ch-ua-mobile"),
                http::HeaderValue::from_static("?0"),
            );
            headers.insert(
                http::header::HeaderName::from_static("sec-ch-ua-platform"),
                http::HeaderValue::from_static("\"Windows\""),
            );
            headers.insert(
                http::header::HeaderName::from_static("dnt"),
                http::HeaderValue::from_static("1"),
            );
            headers.insert(http::header::USER_AGENT, profile.edge_ua.clone());
            headers.insert(
                http::header::ACCEPT_LANGUAGE,
                http::HeaderValue::from_static("en-US,en;q=0.9"),
            );
        }
        "firefox" => {
            headers.insert(http::header::USER_AGENT, profile.firefox_ua.clone());
            headers.insert(
                http::header::HeaderName::from_static("dnt"),
                http::HeaderValue::from_static("1"),
            );
            headers.insert(
                http::header::ACCEPT_LANGUAGE,
                http::HeaderValue::from_static("en-US,en;q=0.5"),
            );
        }
        "safari" => {
            headers.insert(http::header::USER_AGENT, profile.safari_ua.clone());
            headers.insert(
                http::header::ACCEPT_LANGUAGE,
                http::HeaderValue::from_static("en-US,en;q=0.9"),
            );
        }
        "golang" => {
            headers.remove(http::header::USER_AGENT);
            return;
        }
        "curl" => {
            headers.insert(http::header::USER_AGENT, profile.curl_ua.clone());
            return;
        }
        _ => return,
    }
    headers.insert(
        http::header::HeaderName::from_static("sec-fetch-mode"),
        http::HeaderValue::from_static("cors"),
    );
    headers.insert(
        http::header::HeaderName::from_static("sec-fetch-dest"),
        http::HeaderValue::from_static("empty"),
    );
    headers.insert(
        http::header::HeaderName::from_static("sec-fetch-site"),
        http::HeaderValue::from_static("same-origin"),
    );
    let priority = match browser {
        "chrome" | "edge" => "u=1, i",
        "firefox" => "u=4",
        "safari" => "u=3, i",
        _ => "",
    };
    if !priority.is_empty() {
        set_if_missing(
            headers,
            http::header::HeaderName::from_static("priority"),
            priority,
        );
    }
    set_if_missing(headers, http::header::CACHE_CONTROL, "no-cache");
    set_if_missing(headers, http::header::PRAGMA, "no-cache");
    set_if_missing(headers, http::header::ACCEPT, "*/*");
}

struct BrowserHeaders {
    chrome_ua: http::HeaderValue,
    chrome_uach: http::HeaderValue,
    edge_ua: http::HeaderValue,
    edge_uach: http::HeaderValue,
    firefox_ua: http::HeaderValue,
    safari_ua: http::HeaderValue,
    curl_ua: http::HeaderValue,
}

fn browser_headers() -> &'static BrowserHeaders {
    static HEADERS: std::sync::OnceLock<BrowserHeaders> = std::sync::OnceLock::new();
    HEADERS.get_or_init(|| {
        // Matches Mihomo transport/xhttp/browser.go anchored release cadence.
        let now_days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
            / 86_400;
        let chrome_start_days = 20_466_i64; // 2026-01-13 UTC
        let chrome_sample: f64 = rand::random();
        let chrome_diff = (now_days - chrome_start_days - 35)
            - (chrome_sample.powi(2) * 105.0).floor() as i64;
        let chrome_major = (144 + chrome_diff / 35).max(144) as usize;
        let chrome_ua = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome_major}.0.0.0 Safari/537.36"
        );
        let edge_ua = format!("{chrome_ua}Edg/{chrome_major}.0.0.0");

        let firefox_start_days = 19_933_i64; // 2024-07-29 UTC
        let firefox_sample: f64 = rand::random();
        let firefox_diff = (now_days - firefox_start_days - 25)
            - (firefox_sample.powi(2) * 50.0).floor() as i64;
        let firefox_major = (128 + firefox_diff / 30).max(128);
        let firefox_ua = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox_major}.0) Gecko/20100101 Firefox/{firefox_major}.0"
        );

        let curl_start_days = 19_436_i64; // 2023-03-20 UTC
        let curl_sample: f64 = rand::random();
        let curl_diff = (now_days - curl_start_days - 60)
            - (curl_sample.powi(2) * 165.0).floor() as i64;
        let curl_minor = (curl_diff / 57).max(0);
        let curl_ua = format!("curl/8.{curl_minor}.0");

        let safari_ua =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15"
                .to_owned();

        let greased_ch_ua = |major: usize, fork: &str| {
            const GREASE_NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
            const VER_NA: [&str; 3] = ["8", "99", "24"];
            const SHUFFLE3: [[usize; 3]; 6] = [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ];
            let invalid = format!(
                "\"Not{}A{}Brand\";v=\"{}\"",
                GREASE_NA[major % GREASE_NA.len()],
                GREASE_NA[(major + 1) % GREASE_NA.len()],
                VER_NA[major % VER_NA.len()],
            );
            let brands = [
                invalid,
                format!("\"Chromium\";v=\"{major}\""),
                format!("\"{fork}\";v=\"{major}\""),
            ];
            let order = SHUFFLE3[major % SHUFFLE3.len()];
            let mut shuffled = ["", "", ""];
            for (idx, pos) in order.into_iter().enumerate() {
                shuffled[pos] = brands[idx].as_str();
            }
            shuffled.join(", ")
        };

        BrowserHeaders {
            chrome_uach: http::HeaderValue::from_str(&greased_ch_ua(chrome_major, "Google Chrome"))
                .expect("valid chrome ch-ua"),
            edge_uach: http::HeaderValue::from_str(&greased_ch_ua(chrome_major, "Microsoft Edge"))
                .expect("valid edge ch-ua"),
            chrome_ua: http::HeaderValue::from_str(&chrome_ua).expect("valid chrome ua"),
            edge_ua: http::HeaderValue::from_str(&edge_ua).expect("valid edge ua"),
            firefox_ua: http::HeaderValue::from_str(&firefox_ua).expect("valid firefox ua"),
            safari_ua: http::HeaderValue::from_str(&safari_ua).expect("valid safari ua"),
            curl_ua: http::HeaderValue::from_str(&curl_ua).expect("valid curl ua"),
        }
    })
}

pub(super) fn apply_padding(
    request: &mut Request<()>,
    base: &Uri,
    padding: &XHttpPadding,
) -> io::Result<()> {
    let length = padding.bytes.sample();
    let value = if length == 0 {
        String::new()
    } else if padding.tokenish {
        tokenish(length)
    } else {
        "X".repeat(length)
    };
    match padding.placement {
        PaddingPlacement::Header => {
            if length > 0 || !request.headers().contains_key(&padding.header) {
                request
                    .headers_mut()
                    .insert(padding.header.clone(), header_value(&value)?);
            }
        }
        PaddingPlacement::QueryInHeader => {
            if length > 0 || !request.headers().contains_key(&padding.header) {
                let url = format!(
                    "{}://{}{}?{}={}",
                    base.scheme_str().unwrap_or("https"),
                    base.authority().unwrap(),
                    base.path(),
                    padding.key,
                    value
                );
                request
                    .headers_mut()
                    .insert(padding.header.clone(), header_value(&url)?);
            }
        }
        PaddingPlacement::Query => {
            if length > 0 {
                append_query(request, &padding.key, &value)?;
            }
        }
        PaddingPlacement::Cookie => {
            if length > 0 {
                append_cookie(request, &padding.key, &value)?;
            }
        }
    }
    Ok(())
}

pub(super) fn append_cookie(request: &mut Request<()>, key: &str, value: &str) -> io::Result<()> {
    let prefix = request
        .headers()
        .get(http::header::COOKIE)
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| invalid_request())?;
    let cookie = prefix.map_or_else(
        || format!("{key}={value}"),
        |prefix| format!("{prefix}; {key}={value}"),
    );
    request
        .headers_mut()
        .insert(http::header::COOKIE, header_value(&cookie)?);
    Ok(())
}

pub(super) fn header_value(value: &str) -> io::Result<HeaderValue> {
    let mut value = HeaderValue::from_str(value).map_err(|_| invalid_request())?;
    value.set_sensitive(true);
    Ok(value)
}

pub(super) fn invalid_request() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid or oversized XHTTP request",
    )
}

fn tokenish(target: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::rng();
    let mut result = String::with_capacity(target * 8 / 5 + 1);
    let mut bits: usize = 0;
    while bits.div_ceil(8) < target {
        let ch = ALPHABET[rng.random_range(0..ALPHABET.len())];
        // Code widths for ASCII alphanumerics from RFC 7541 Appendix B.
        // Incrementally target the encoded byte count; no HTTP encoder fork.
        bits += match ch {
            b'0'..=b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
            b'3'..=b'9'
            | b'A'
            | b'b'
            | b'd'
            | b'f'
            | b'g'
            | b'h'
            | b'l'
            | b'm'
            | b'n'
            | b'p'
            | b'r'
            | b'u' => 6,
            b'X' | b'Z' => 8,
            _ => 7,
        };
        result.push(char::from(ch));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_body_shares_the_frozen_batch_without_a_second_payload_allocation() {
        let batch = bytes::Bytes::from(vec![7; crate::limits::XHTTP_PACKET_BATCH_BYTES]);
        let (request, payload, count) =
            packet_payload(Request::new(()), &batch, &DataPlacement::Body).unwrap();
        assert_eq!(count, batch.len());
        assert!(request.headers().is_empty());
        assert_eq!(payload.as_ptr(), batch.as_ptr());
        drop(batch);
        assert_eq!(payload.len(), count);
        assert!(payload.iter().all(|byte| *byte == 7));
    }

    #[test]
    fn padding_zero_matches_mihomo_header_and_query_behavior() {
        let base: Uri = "https://example.com/path".parse().unwrap();

        let mut request = Request::new(());
        let padding = XHttpPadding {
            bytes: crate::config::xhttp::IntegerRange { min: 0, max: 0 },
            ..Default::default()
        };
        apply_padding(&mut request, &base, &padding).unwrap();
        assert_eq!(
            request
                .headers()
                .get(http::header::REFERER)
                .and_then(|v| v.to_str().ok()),
            Some("https://example.com/path?x_padding=")
        );
        assert_eq!(request.uri().query(), None);

        let mut custom_referer = Request::new(());
        custom_referer.headers_mut().insert(
            http::header::REFERER,
            http::HeaderValue::from_static("https://cover.example/"),
        );
        apply_padding(&mut custom_referer, &base, &padding).unwrap();
        assert_eq!(
            custom_referer
                .headers()
                .get(http::header::REFERER)
                .and_then(|v| v.to_str().ok()),
            Some("https://cover.example/")
        );

        for placement in [PaddingPlacement::Query, PaddingPlacement::Cookie] {
            let mut request = Request::new(());
            let padding = XHttpPadding {
                bytes: crate::config::xhttp::IntegerRange { min: 0, max: 0 },
                placement,
                ..Default::default()
            };
            apply_padding(&mut request, &base, &padding).unwrap();
            assert!(request.headers().is_empty());
            assert_eq!(request.uri().query(), None);
        }
    }

    #[test]
    fn default_headers_inject_chrome_fetch_and_respect_custom_ua() {
        let mut headers = http::HeaderMap::new();
        apply_default_headers(&mut headers);
        assert!(
            headers
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ua| ua.contains("Chrome/"))
        );
        assert_eq!(
            headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()),
            Some("cors")
        );
        assert_eq!(
            headers.get("priority").and_then(|v| v.to_str().ok()),
            Some("u=1, i")
        );

        let mut custom = http::HeaderMap::new();
        custom.insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static("custom-client/1.0"),
        );
        apply_default_headers(&mut custom);
        assert_eq!(custom.len(), 1);
        assert_eq!(
            custom
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok()),
            Some("custom-client/1.0")
        );

        let mut golang = http::HeaderMap::new();
        golang.insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static("golang"),
        );
        apply_default_headers(&mut golang);
        assert!(!golang.contains_key(http::header::USER_AGENT));
    }
}
