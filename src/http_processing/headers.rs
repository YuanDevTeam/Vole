//! Ordered header validation and conversions shared by HTTP/1 and HTTP/2 adapters.
use super::rules::validate_header_value;
use std::io;

pub(crate) type Fields = Vec<(String, String)>;
#[cfg(feature = "inbound-http")]
#[path = "alt_svc.rs"]
pub(crate) mod alt_svc;
pub(crate) const MAX_FIELDS: usize = 100;
pub(crate) const MAX_BYTES: usize = 32 * 1024;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "HTTP header validation failed")
}

pub(crate) fn check(fields: &[(String, String)]) -> io::Result<()> {
    if fields.len() > MAX_FIELDS {
        return Err(invalid());
    }
    let mut size = 0usize;
    for (name, value) in fields {
        http::header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
        validate_header_value(value).map_err(|_| invalid())?;
        size = size
            .checked_add(name.len() + value.len() + 32)
            .filter(|size| *size <= MAX_BYTES)
            .ok_or_else(invalid)?;
    }
    Ok(())
}

/// Cross-origin cleaning precedes script modifications: rollback must not restore
/// credentials belonging to the original authority.
pub(crate) fn strip_origin_credentials(fields: &mut Fields) {
    fields.retain(|(name, _)| {
        !name.eq_ignore_ascii_case("authorization") && !name.eq_ignore_ascii_case("cookie")
    });
}

pub(crate) fn to_map(fields: Fields) -> Option<http::HeaderMap> {
    let mut converted = http::HeaderMap::with_capacity(fields.len());
    for (name, value) in fields {
        converted.append(
            http::header::HeaderName::from_bytes(name.as_bytes()).ok()?,
            http::header::HeaderValue::from_bytes(value.as_bytes()).ok()?,
        );
    }
    Some(converted)
}

pub(crate) fn from_map(fields: &http::HeaderMap) -> Option<Fields> {
    if fields.len() > MAX_FIELDS {
        return None;
    }
    let mut size = 0usize;
    let mut result = Vec::with_capacity(fields.len());
    for (name, value) in fields {
        size = size.checked_add(name.as_str().len() + value.len() + 32)?;
        if size > MAX_BYTES {
            return None;
        }
        let value = std::str::from_utf8(value.as_bytes()).ok()?;
        result.push((name.as_str().to_owned(), value.to_owned()));
    }
    Some(result)
}
