//! Bounded HTTP body collection and decoding for scripts requiring bodies.
use super::body_budget as budget;
#[path = "body_codec.rs"]
mod codec;
pub(crate) use budget::{Budget, BudgetedBytes, MAX_BODY};

use super::{
    diagnostics::{self, BodyPoint, Counter},
    headers::Fields,
    rules::Phase,
};
use bytes::Bytes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bypass {
    ForbiddenBody,
    Streaming,
    Trailers,
    Encoding,
    IdentityExcluded,
    Budget,
    Size,
    Transform,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Unsupported,
}

/// Capture before request modifications. Content negotiation must reflect the
/// client that will actually receive the response.
#[derive(Clone, Copy)]
pub(crate) struct OriginalRequestMeta {
    pub(crate) head: bool,
    pub(crate) connect: bool,
    pub(crate) identity_allowed: bool,
}

impl OriginalRequestMeta {
    pub(crate) fn new(method: &str, fields: &Fields) -> Self {
        Self {
            head: method == "HEAD",
            connect: method == "CONNECT",
            identity_allowed: identity_allowed(
                fields
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
                    .map(|(_, value)| Some(value.as_str())),
            ),
        }
    }
}

pub(crate) struct WireBodyMeta {
    pub(crate) encoding: Encoding,
    pub(crate) length: Option<u64>,
    bypass: Option<Bypass>,
    invalid_charset: bool,
}

impl WireBodyMeta {
    pub(crate) fn new(
        fields: &Fields,
        original: &OriginalRequestMeta,
        phase: Phase,
        status: Option<u16>,
        length: Option<u64>,
        upgraded: bool,
    ) -> Self {
        let values = |name: &'static str| {
            fields
                .iter()
                .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        let mut encodings = values("content-encoding")
            .flat_map(|value| value.split(','))
            .map(str::trim);
        let encoding = match encodings.next() {
            None => Encoding::Identity,
            Some(value) if value.eq_ignore_ascii_case("identity") => Encoding::Identity,
            Some(value) if value.eq_ignore_ascii_case("gzip") => Encoding::Gzip,
            Some(value) if value.eq_ignore_ascii_case("deflate") => Encoding::Deflate,
            Some(value) if value.eq_ignore_ascii_case("br") => Encoding::Brotli,
            _ => Encoding::Unsupported,
        };
        let encoding = if encodings.next().is_some() {
            Encoding::Unsupported
        } else {
            encoding
        };
        let mut bypass = None;
        let mut invalid_charset = false;
        if original.head
            || original.connect
            || upgraded
            || status.is_some_and(|status| status < 200 || matches!(status, 204 | 205 | 304))
        {
            bypass = Some(Bypass::ForbiddenBody);
        } else if status == Some(206) || values("content-range").next().is_some() {
            bypass = Some(Bypass::Streaming);
        } else if values("trailer").next().is_some() {
            bypass = Some(Bypass::Trailers);
        } else if phase == Phase::Response && !original.identity_allowed {
            bypass = Some(Bypass::IdentityExcluded);
        }
        let mut content_types = 0;
        for content_type in values("content-type") {
            content_types += 1;
            let mut parts = content_type.split(';');
            let media_type = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
            if media_type == "text/event-stream"
                || media_type == "application/grpc"
                || media_type.starts_with("application/grpc+")
                || media_type.starts_with("multipart/")
            {
                bypass = Some(Bypass::Streaming);
            }
            for parameter in parts {
                if let Some((key, value)) = parameter.split_once('=')
                    && key.trim().eq_ignore_ascii_case("charset")
                    && !matches!(
                        value.trim().trim_matches('"').to_ascii_lowercase().as_str(),
                        "utf-8" | "utf8"
                    )
                {
                    invalid_charset = true;
                }
            }
        }
        if content_types > 1 {
            invalid_charset = true;
        }
        Self {
            encoding,
            length,
            bypass,
            invalid_charset,
        }
    }

    pub(crate) fn common_eligibility(&self) -> Result<(), Bypass> {
        if let Some(reason) = self.bypass {
            return Err(reason);
        }
        if self.encoding == Encoding::Unsupported {
            return Err(Bypass::Encoding);
        }
        if self.length.is_some_and(|length| length > MAX_BODY as u64) {
            return Err(Bypass::Size);
        }
        Ok(())
    }
}

fn quality(value: &str) -> Option<u16> {
    let value = value.trim();
    let (integer, fraction) = value.split_once('.').unwrap_or((value, ""));
    if !matches!(integer, "0" | "1")
        || fraction.len() > 3
        || !fraction.bytes().all(|value| value.is_ascii_digit())
    {
        return None;
    }
    let decimal = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u16>().ok()? * 10u16.pow(3 - fraction.len() as u32)
    };
    if integer == "1" {
        (decimal == 0).then_some(1000)
    } else {
        Some(decimal)
    }
}

pub(super) fn identity_allowed<'a>(values: impl IntoIterator<Item = Option<&'a str>>) -> bool {
    let mut identity = None;
    let mut wildcard = None;
    for value in values {
        let Some(value) = value else {
            return false;
        };
        for coding in value.split(',').filter(|coding| !coding.trim().is_empty()) {
            let mut parts = coding.split(';');
            let token = parts.next().unwrap_or_default().trim();
            let mut weight = 1000;
            let mut seen_quality = false;
            for parameter in parts {
                let Some((name, value)) = parameter.split_once('=') else {
                    return false;
                };
                if !name.trim().eq_ignore_ascii_case("q") || seen_quality {
                    return false;
                }
                let Some(parsed) = quality(value) else {
                    return false;
                };
                seen_quality = true;
                weight = parsed;
            }
            let slot = if token.eq_ignore_ascii_case("identity") {
                &mut identity
            } else if token == "*" {
                &mut wildcard
            } else {
                continue;
            };
            if slot.is_some() {
                return false;
            }
            *slot = Some(weight);
        }
    }
    identity.or(wildcard).is_none_or(|quality| quality != 0)
}

pub(crate) struct Transaction {
    budget: Budget,
    raw: BudgetedBytes,
    #[cfg(any(test, target_os = "android"))]
    grow: bool,
    encoding: Encoding,
    invalid_charset: bool,
}

impl Transaction {
    pub(crate) fn begin_shared(
        budget: &Budget,
        wire: &WireBodyMeta,
        script_body: bool,
    ) -> Result<Self, Bypass> {
        if !script_body {
            return Err(Bypass::ForbiddenBody);
        }
        diagnostics::increment(Counter::CollectorSharedRequested);
        let result = (|| {
            wire.common_eligibility()?;
            let grow = cfg!(target_os = "android") && wire.length.is_none();
            let capacity = if grow {
                0
            } else {
                wire.length.map_or(MAX_BODY + 1, |length| length as usize)
            };
            Ok(Self {
                budget: budget.clone(),
                raw: BudgetedBytes::new_shared_collector(budget, capacity, wire.length.is_some())
                    .ok_or(Bypass::Budget)?,
                #[cfg(any(test, target_os = "android"))]
                grow,
                encoding: wire.encoding,
                invalid_charset: wire.invalid_charset,
            })
        })();
        match &result {
            Ok(_) => diagnostics::increment(Counter::CollectorAdmitted),
            Err(reason) => diagnostics::body_bypass(BodyPoint::SharedAdmission, *reason),
        }
        result
    }

    pub(crate) fn remaining(&self) -> usize {
        self.raw.remaining()
    }

    pub(crate) fn reserve_collection(&mut self, requested: usize) -> Result<usize, Bypass> {
        #[cfg(any(test, target_os = "android"))]
        if self.grow {
            let filled = self.raw.as_ref().len();
            let limit = MAX_BODY + 1;
            let count = requested.min(limit - filled);
            if count > self.raw.remaining() {
                let capacity = (filled + count).next_power_of_two().min(limit);
                let mut replacement =
                    BudgetedBytes::new(&self.budget, capacity).ok_or_else(|| {
                        diagnostics::body_bypass(BodyPoint::Collection, Bypass::Budget);
                        Bypass::Budget
                    })?;
                replacement
                    .extend(self.raw.as_ref())
                    .map_err(|_| Bypass::Budget)?;
                self.raw = replacement;
            }
            return Ok(count);
        }
        Ok(requested.min(self.remaining()))
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<(), Bypass> {
        self.raw.extend(bytes).map_err(|_| {
            diagnostics::body_bypass(BodyPoint::Collection, Bypass::Size);
            Bypass::Size
        })?;
        if self.raw.as_ref().len() > MAX_BODY {
            diagnostics::body_bypass(BodyPoint::Collection, Bypass::Size);
            return Err(Bypass::Size);
        }
        Ok(())
    }

    pub(crate) fn into_raw(self) -> BudgetedBytes {
        self.raw
    }

    pub(crate) fn finish_shared(self, has_trailers: bool) -> Entity {
        diagnostics::increment(Counter::CollectorFinished);
        let decoded = if has_trailers {
            Err(Bypass::Trailers)
        } else if self.raw.as_ref().len() > MAX_BODY {
            Err(Bypass::Size)
        } else {
            codec::decode(self.raw.as_ref(), self.encoding, &self.budget)
        };
        let wire = self.raw.into_bytes();
        match decoded {
            Ok(decoded) => Entity {
                logical: Some(decoded.map_or_else(|| wire.clone(), BudgetedBytes::into_bytes)),
                wire,
                budget: self.budget,
                bypass: None,
                changed: false,
                original_text: !self.invalid_charset,
            },
            Err(reason) => {
                diagnostics::body_bypass(BodyPoint::SharedDecode, reason);
                Entity {
                    wire,
                    logical: None,
                    budget: self.budget,
                    bypass: Some(reason),
                    changed: false,
                    original_text: !self.invalid_charset,
                }
            }
        }
    }
}

/// Complete wire representation and its decoded logical view.
#[derive(Clone)]
pub(crate) struct Entity {
    wire: Bytes,
    logical: Option<Bytes>,
    budget: Budget,
    pub(crate) bypass: Option<Bypass>,
    changed: bool,
    original_text: bool,
}

impl Entity {
    pub(crate) fn from_budgeted(bytes: BudgetedBytes) -> Self {
        let budget = bytes.budget().clone();
        let wire = bytes.into_bytes();
        Self {
            logical: Some(wire.clone()),
            wire,
            budget,
            bypass: None,
            changed: true,
            original_text: true,
        }
    }

    pub(crate) fn wire(&self) -> &Bytes {
        &self.wire
    }

    pub(crate) fn logical_bytes(&self) -> Option<Bytes> {
        self.logical.clone()
    }

    pub(crate) fn into_wire(self) -> Bytes {
        self.wire
    }

    pub(crate) fn changed(&self) -> bool {
        self.changed
    }

    pub(crate) fn original_text_allowed(&self) -> bool {
        self.original_text
    }

    pub(crate) fn replace(&mut self, bytes: BudgetedBytes) -> Result<(), BudgetedBytes> {
        if !self.budget.same_ledger(bytes.budget()) {
            return Err(bytes);
        }
        let bytes = bytes.into_bytes();
        self.wire = bytes.clone();
        self.logical = Some(bytes);
        self.bypass = None;
        self.changed = true;
        Ok(())
    }
}

pub(crate) fn repair_metadata_kind(fields: &mut Fields, length: usize, text: bool) {
    fields.retain(|(name, _)| {
        !matches!(
            name.to_ascii_lowercase().as_str(),
            "content-length"
                | "transfer-encoding"
                | "content-encoding"
                | "etag"
                | "last-modified"
                | "content-md5"
                | "content-digest"
                | "repr-digest"
                | "signature"
                | "signature-input"
                | "accept-ranges"
                | "content-range"
        )
    });
    for (name, value) in fields.iter_mut() {
        if text && name.eq_ignore_ascii_case("content-type") {
            let mut pieces = value.split(';');
            let mut repaired = pieces.next().unwrap_or_default().to_owned();
            for parameter in pieces {
                if parameter
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("charset"))
                {
                    continue;
                }
                repaired.push(';');
                repaired.push_str(parameter);
            }
            repaired.push_str("; charset=utf-8");
            *value = repaired;
        }
    }
    fields.push(("Content-Length".into(), length.to_string()));
}

#[cfg(test)]
mod tests {
    include!("shared_collector_body_memory_tests.rs");
}
