//! Bounded DNS wire primitives and caches used by the runtime DNS service.
//!
//! This module deliberately contains no network transport. Callers own query
//! scheduling and cancellation. Every allocation retained by the cache and
//! redir-host table is bounded by the configured count and wire/record limits,
//! while concurrent query
//! activity is observed rather than rejected by a fixed local admission cap.

mod cache;
pub(crate) mod fake_ip;
pub(crate) mod fallback;
pub(crate) mod hosts;
mod http2;
mod https;
mod options;
pub(crate) mod policy;
#[cfg(feature = "dns-quic")]
mod quic;
pub(crate) mod trace;

pub mod resolution;
pub mod runtime;
pub(crate) mod source;

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use sha2::{Digest as _, Sha256};

pub const MAX_MESSAGE_SIZE: usize = 4_096;
pub(crate) const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum number of resource records scanned across all response sections.
pub const MAX_RESPONSE_RECORDS: usize = 64;
/// Maximum number of unique addresses retained in the typed cache and hints.
pub const MAX_ANSWERS: usize = 16;
pub const MAX_NAME_LEN: usize = 253;
pub const MAX_COMPRESSION_JUMPS: usize = 16;
/// Default result count per DNS role; configuration may choose another count.
pub const MAX_CACHE_ENTRIES: usize = 4_096;
pub const MAX_REDIR_HOST_ENTRIES: usize = 256;
pub const MAX_OPAQUE_RECORDS: usize = 64;
pub const MAX_OPAQUE_CACHE_ENTRIES: usize = 64;
pub const MAX_OPAQUE_CACHE_BYTES: usize = 256 * 1024;
pub const MAX_OPAQUE_CACHE_ENTRY_BYTES: usize = MAX_MESSAGE_SIZE;

pub const MIN_TTL_SECS: u32 = 30;
pub const MAX_TTL_SECS: u32 = 3_600;
pub const NEGATIVE_TTL_SECS: u32 = 30;

const DNS_HEADER_LEN: usize = 12;
const CLASS_IN: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_OPT: u16 = 41;
const RCODE_NOERROR: u8 = 0;
const RCODE_NXDOMAIN: u8 = 3;

pub type Result<T> = std::result::Result<T, DnsError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    MessageTooLarge,
    Truncated,
    TruncatedResponse,
    NotAQuery,
    NotAResponse,
    UnsupportedOpcode,
    ReservedFlag,
    InvalidQuestionCount,
    QueryContainsAnswers,
    QueryContainsAuthorityRecords,
    TooManyAnswers,
    TooManyRecords,
    UnsupportedQuestionType,
    UnsupportedQuestionClass,
    InvalidName,
    NameTooLong,
    CompressionPointerLoop,
    TooManyCompressionJumps,
    InvalidRecord,
    InvalidCnameChain,
    TrailingData,
    EmptyCacheValue,
    TooManyCacheAddresses,
    AddressFamilyMismatch,
    InvalidRcode,
    ResponseMismatch,
    ExpectedOpaqueQuestion,
    CacheAllocation,
}

impl fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MessageTooLarge => "DNS message exceeds 4096 bytes",
            Self::Truncated => "truncated DNS message",
            Self::TruncatedResponse => "DNS response has the TC flag set",
            Self::NotAQuery => "DNS message is not a query",
            Self::NotAResponse => "DNS message is not a response",
            Self::UnsupportedOpcode => "unsupported DNS opcode",
            Self::ReservedFlag => "reserved DNS flag is set",
            Self::InvalidQuestionCount => "DNS message must contain exactly one question",
            Self::QueryContainsAnswers => "DNS query contains answer records",
            Self::QueryContainsAuthorityRecords => "DNS query contains authority records",
            Self::TooManyAnswers => "DNS response contains more than 64 resource records",
            Self::TooManyRecords => "DNS message contains more than 64 resource records",
            Self::UnsupportedQuestionType => "DNS question type is not A or AAAA",
            Self::UnsupportedQuestionClass => "DNS question class is not IN",
            Self::InvalidName => "invalid DNS name",
            Self::NameTooLong => "DNS name exceeds 253 bytes",
            Self::CompressionPointerLoop => "DNS compression pointer loop",
            Self::TooManyCompressionJumps => "DNS name exceeds 16 compression jumps",
            Self::InvalidRecord => "invalid DNS resource record",
            Self::InvalidCnameChain => "invalid DNS CNAME chain",
            Self::TrailingData => "DNS message contains trailing data",
            Self::EmptyCacheValue => "positive DNS cache value has no addresses",
            Self::TooManyCacheAddresses => "DNS cache value contains more than 16 addresses",
            Self::AddressFamilyMismatch => "DNS cache address does not match the question type",
            Self::InvalidRcode => "DNS response code exceeds four bits",
            Self::ResponseMismatch => "DNS response ID or question does not match the query",
            Self::ExpectedOpaqueQuestion => "DNS question type is A or AAAA, not opaque",
            Self::CacheAllocation => "DNS cache allocation failed",
        })
    }
}

impl std::error::Error for DnsError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum QueryType {
    A = 1,
    Aaaa = 28,
}

impl QueryType {
    fn from_wire(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::A),
            28 => Ok(Self::Aaaa),
            _ => Err(DnsError::UnsupportedQuestionType),
        }
    }
}

/// Classification used before choosing the typed A/AAAA path or the bounded
/// opaque relay path. The original 16-bit qtype always remains available on
/// [`WireQuestion::query_type`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsQueryKind {
    Address(QueryType),
    Opaque,
}

/// Canonical single-question cache and response-validation key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WireQuestion {
    pub name: String,
    pub query_type: u16,
    pub query_class: u16,
}

/// A structurally validated single-question IN query. This classifier accepts
/// every 16-bit qtype; callers keep using [`parse_query`] for typed A/AAAA
/// response processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedDnsQuery {
    pub id: u16,
    pub recursion_desired: bool,
    pub question: WireQuestion,
    pub kind: DnsQueryKind,
    udp_payload_size: u16,
    question_wire: Box<[u8]>,
    semantics_digest: [u8; 32],
    // Plain address lookups use the small address cache. Client EDNS or
    // semantic flags require retaining the validated wire response instead.
    needs_wire_cache: bool,
    dnssec_context: bool,
}

impl ClassifiedDnsQuery {
    #[must_use]
    pub const fn is_opaque(&self) -> bool {
        matches!(self.kind, DnsQueryKind::Opaque)
    }

    #[must_use]
    pub const fn udp_payload_size(&self) -> u16 {
        self.udp_payload_size
    }

    /// Canonical uncompressed question bytes, excluding the DNS header.
    #[must_use]
    pub fn question_wire(&self) -> &[u8] {
        &self.question_wire
    }
}

/// Why a validated opaque response may or may not enter the wire cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueCachePolicy {
    NotCacheable,
    Positive { lifetime_secs: u32 },
    Negative { lifetime_secs: u32 },
}

impl OpaqueCachePolicy {
    const fn lifetime_secs(self) -> Option<u32> {
        match self {
            Self::NotCacheable => None,
            Self::Positive { lifetime_secs } | Self::Negative { lifetime_secs } => {
                Some(lifetime_secs)
            }
        }
    }
}

/// Owned, bounded opaque response produced by [`validate_opaque_response`].
/// The private TTL-offset list is the only mutation metadata retained by the
/// cache; its length is bounded by [`MAX_OPAQUE_RECORDS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOpaqueResponse {
    wire: Box<[u8]>,
    question: WireQuestion,
    semantics_digest: [u8; 32],
    ttl_offsets: Box<[u16]>,
    rcode: u16,
    cache_policy: OpaqueCachePolicy,
    stale_eligible: bool,
}

impl ValidatedOpaqueResponse {
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    #[must_use]
    pub fn into_wire(self) -> Vec<u8> {
        self.wire.into_vec()
    }

    #[must_use]
    pub const fn rcode(&self) -> u16 {
        self.rcode
    }

    #[must_use]
    pub const fn cache_policy(&self) -> OpaqueCachePolicy {
        self.cache_policy
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub query_type: QueryType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub ttl: u32,
    pub data: RecordData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub authoritative: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: u8,
    pub question: DnsQuestion,
    /// Supported IN-class records from the answer section. Unknown answer
    /// types are validated and skipped without being retained.
    pub answers: Vec<DnsRecord>,
    /// The answer count from the DNS header, including skipped record types.
    pub answer_count: u16,
}

struct ParsedQuestionHeader {
    id: u16,
    flags: u16,
    answer_count: u16,
    authority_count: u16,
    additional_count: u16,
    question: DnsQuestion,
    records_offset: usize,
}

struct WireQuestionHeader {
    id: u16,
    flags: u16,
    answer_count: u16,
    authority_count: u16,
    additional_count: u16,
    question: WireQuestion,
    records_offset: usize,
}

struct ScannedRecord {
    owner: String,
    record_type: u16,
    record_class: u16,
    ttl: u32,
    ttl_offset: u16,
    data_start: u16,
    data_end: u16,
}

/// Builds a recursive A or AAAA query containing exactly one question.
pub fn build_query(id: u16, name: &str, query_type: QueryType) -> Result<Vec<u8>> {
    build_wire_query(id, name, query_type as u16)
}

/// Builds one bounded IN query without narrowing the resource-record type.
pub(crate) fn build_wire_query(id: u16, name: &str, query_type: u16) -> Result<Vec<u8>> {
    let name = canonicalize_name(name)?;
    let mut message = Vec::with_capacity(DNS_HEADER_LEN + name.len() + 6);
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100_u16.to_be_bytes()); // RD
    message.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
    message.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT
    message.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    message.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT
    encode_name(&name, &mut message);
    message.extend_from_slice(&query_type.to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    debug_assert!(message.len() <= MAX_MESSAGE_SIZE);
    Ok(message)
}

/// HTTPS ECH is the binary key 5 parameter of the first applicable answer in
/// wire order. Other SVCB fields never change the proxy's dial/SNI/ALPN policy.
pub(crate) fn https_ech_config(query: &[u8], response: &[u8]) -> Result<Vec<u8>> {
    let query = classify_query(query)?;
    let validated = validate_opaque_response(&query, response)?;
    if validated.rcode != u16::from(RCODE_NOERROR) || response[2] & 0x02 != 0 {
        return Err(DnsError::InvalidRecord);
    }
    let header = parse_wire_question_header(response)?;
    let mut cursor = header.records_offset;
    for _ in 0..header.answer_count {
        let record = scan_record(response, &mut cursor)?;
        if record.record_type != 65 || record.record_class != CLASS_IN {
            continue;
        }
        let rdata = &response[usize::from(record.data_start)..usize::from(record.data_end)];
        if let Some(ech) = svcb_ech_parameter(rdata)? {
            return Ok(ech.to_vec());
        }
    }
    Err(DnsError::InvalidRecord)
}

fn svcb_ech_parameter(mut data: &[u8]) -> Result<Option<&[u8]>> {
    // RFC 9460: priority and an uncompressed TargetName. Bound every label and
    // the full name before examining strictly increasing unique SvcParam keys.
    data = data.get(2..).ok_or(DnsError::InvalidRecord)?;
    let mut total = 0usize;
    loop {
        let (&length, rest) = data.split_first().ok_or(DnsError::InvalidRecord)?;
        if length > 63 {
            return Err(DnsError::InvalidRecord);
        }
        total += 1 + usize::from(length);
        if total > 255 {
            return Err(DnsError::InvalidRecord);
        }
        data = rest
            .get(usize::from(length)..)
            .ok_or(DnsError::InvalidRecord)?;
        if length == 0 {
            break;
        }
    }
    let mut previous = None;
    let mut ech = None;
    while !data.is_empty() {
        let header = data.get(..4).ok_or(DnsError::InvalidRecord)?;
        let key = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if previous.is_some_and(|old| key <= old) {
            return Err(DnsError::InvalidRecord);
        }
        previous = Some(key);
        let (value, rest) = data[4..]
            .split_at_checked(length)
            .ok_or(DnsError::InvalidRecord)?;
        if key == 5 {
            ech = Some(value);
        }
        data = rest;
    }
    Ok(ech)
}

/// Classifies a bounded single-question IN query without narrowing its qtype.
/// Query answer and authority sections are rejected. The additional section is
/// restricted to at most one structurally valid EDNS OPT record.
pub fn classify_query(message: &[u8]) -> Result<ClassifiedDnsQuery> {
    let parsed = parse_wire_question_header(message)?;
    if parsed.flags & 0x8000 != 0 {
        return Err(DnsError::NotAQuery);
    }
    if parsed.answer_count != 0 {
        return Err(DnsError::QueryContainsAnswers);
    }
    if parsed.authority_count != 0 {
        return Err(DnsError::QueryContainsAuthorityRecords);
    }
    if usize::from(parsed.additional_count) > 1 {
        return Err(DnsError::InvalidRecord);
    }

    let mut cursor = parsed.records_offset;
    let mut udp_payload_size: u16 = 512;
    let mut dnssec_context =
        parsed.flags & 0x0030 != 0 || dnssec_record_type(parsed.question.query_type);
    for _ in 0..parsed.additional_count {
        let record = scan_record(message, &mut cursor)?;
        if record.record_type != TYPE_OPT || !record.owner.is_empty() {
            return Err(DnsError::InvalidRecord);
        }
        udp_payload_size = record.record_class.clamp(512, MAX_MESSAGE_SIZE as u16);
        dnssec_context |= record.ttl & 0x8000 != 0;
        validate_edns_options(
            message,
            usize::from(record.data_start),
            usize::from(record.data_end),
        )?;
    }
    if cursor != message.len() {
        return Err(DnsError::TrailingData);
    }

    let kind = match parsed.question.query_type {
        1 => DnsQueryKind::Address(QueryType::A),
        28 => DnsQueryKind::Address(QueryType::Aaaa),
        _ => DnsQueryKind::Opaque,
    };
    let question_wire = encode_wire_question(&parsed.question);
    let semantics_digest = Sha256::digest(&message[2..]).into();
    Ok(ClassifiedDnsQuery {
        id: parsed.id,
        recursion_desired: parsed.flags & 0x0100 != 0,
        question: parsed.question,
        kind,
        udp_payload_size,
        question_wire,
        semantics_digest,
        needs_wire_cache: parsed.additional_count != 0 || parsed.flags & !0x0100 != 0,
        dnssec_context,
    })
}

/// Builds a response containing only the original encoded question. The
/// caller supplies a four-bit rcode; QR and RA are set, and the client's RD
/// bit is preserved.
pub fn synthesize_empty_response(query: &ClassifiedDnsQuery, rcode: u8) -> Result<Vec<u8>> {
    if rcode > 0x0f {
        return Err(DnsError::InvalidRcode);
    }
    let mut response = Vec::with_capacity(DNS_HEADER_LEN + query.question_wire.len());
    response.extend_from_slice(&query.id.to_be_bytes());
    let mut flags = 0x8000 | 0x0080 | u16::from(rcode); // QR | RA | RCODE
    if query.recursion_desired {
        flags |= 0x0100;
    }
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query.question_wire);
    Ok(response)
}

/// Builds a truncated (`TC=1`) header+question response when a UDP reply
/// exceeds the client's advertised UDP payload budget.
pub fn synthesize_truncated_response(query: &ClassifiedDnsQuery, rcode: u8) -> Result<Vec<u8>> {
    let mut response = synthesize_empty_response(query, rcode)?;
    response[2] |= 0x02;
    Ok(response)
}

/// Builds a local SERVFAIL after all configured upstreams fail.
pub fn synthesize_servfail_response(query: &ClassifiedDnsQuery) -> Vec<u8> {
    synthesize_empty_response(query, 2).expect("SERVFAIL is a four-bit DNS rcode")
}

/// Performs a complete bounded scan of an opaque response and checks that it
/// belongs to `query`. Unknown RDATA stays opaque; every owner name, RR length,
/// section count and trailing byte is nevertheless validated before the wire
/// payload can enter [`OpaqueDnsCache`].
pub fn validate_opaque_response(
    query: &ClassifiedDnsQuery,
    response: &[u8],
) -> Result<ValidatedOpaqueResponse> {
    if !query.is_opaque() {
        return Err(DnsError::ExpectedOpaqueQuestion);
    }
    validate_wire_response(query, response)
}

fn validate_wire_response(
    query: &ClassifiedDnsQuery,
    response: &[u8],
) -> Result<ValidatedOpaqueResponse> {
    let parsed = parse_wire_question_header(response)?;
    if parsed.flags & 0x8000 == 0 {
        return Err(DnsError::NotAResponse);
    }
    if parsed.id != query.id || parsed.question != query.question {
        return Err(DnsError::ResponseMismatch);
    }
    if parsed.flags & 0x0200 != 0 {
        return Err(DnsError::TruncatedResponse);
    }

    let record_count = usize::from(parsed.answer_count)
        .checked_add(usize::from(parsed.authority_count))
        .and_then(|count| count.checked_add(usize::from(parsed.additional_count)))
        .ok_or(DnsError::TooManyRecords)?;
    if record_count > MAX_OPAQUE_RECORDS {
        return Err(DnsError::TooManyRecords);
    }

    let mut cursor = parsed.records_offset;
    let mut ttl_offsets = Vec::with_capacity(record_count);
    let mut minimum_ttl = None;
    let section_counts = [
        parsed.answer_count,
        parsed.authority_count,
        parsed.additional_count,
    ];
    let mut seen_opt = false;
    let mut extended_rcode = 0_u8;
    let mut authority_has_soa = false;
    let mut dnssec_context = query.dnssec_context || parsed.flags & 0x0030 != 0;
    for (section, count) in section_counts.into_iter().enumerate() {
        for _ in 0..count {
            let record = scan_record(response, &mut cursor)?;
            dnssec_context |= dnssec_record_type(record.record_type);
            if section == 1
                && record.record_type == 6
                && record.record_class == query.question.query_class
            {
                authority_has_soa = true;
            }
            if record.record_type == TYPE_OPT {
                if section != 2 || seen_opt || !record.owner.is_empty() {
                    return Err(DnsError::InvalidRecord);
                }
                seen_opt = true;
                extended_rcode = (record.ttl >> 24) as u8;
                dnssec_context |= record.ttl & 0x8000 != 0;
                validate_edns_options(
                    response,
                    usize::from(record.data_start),
                    usize::from(record.data_end),
                )?;
            } else {
                ttl_offsets.push(record.ttl_offset);
                minimum_ttl =
                    Some(minimum_ttl.map_or(record.ttl, |value: u32| value.min(record.ttl)));
            }
        }
    }
    if cursor != response.len() {
        return Err(DnsError::TrailingData);
    }

    let header_rcode = (parsed.flags & 0x000f) as u8;
    let rcode = (u16::from(extended_rcode) << 4) | u16::from(header_rcode);
    let cache_policy = if extended_rcode != 0 {
        OpaqueCachePolicy::NotCacheable
    } else if header_rcode == RCODE_NXDOMAIN {
        OpaqueCachePolicy::Negative {
            lifetime_secs: NEGATIVE_TTL_SECS,
        }
    } else if header_rcode == RCODE_NOERROR && parsed.answer_count == 0 {
        if authority_has_soa {
            OpaqueCachePolicy::Negative {
                lifetime_secs: NEGATIVE_TTL_SECS,
            }
        } else {
            OpaqueCachePolicy::NotCacheable
        }
    } else if header_rcode == RCODE_NOERROR {
        match minimum_ttl {
            Some(0) | None => OpaqueCachePolicy::NotCacheable,
            Some(ttl) => OpaqueCachePolicy::Positive {
                lifetime_secs: clamp_ttl(ttl),
            },
        }
    } else {
        OpaqueCachePolicy::NotCacheable
    };

    Ok(ValidatedOpaqueResponse {
        wire: response.to_vec().into_boxed_slice(),
        question: parsed.question,
        semantics_digest: query.semantics_digest,
        ttl_offsets: ttl_offsets.into_boxed_slice(),
        rcode,
        cache_policy,
        stale_eligible: matches!(cache_policy, OpaqueCachePolicy::Positive { .. })
            && !dnssec_context,
    })
}

// Keep signed-response lifetime policy separate from ordinary positive TTLs.
const fn dnssec_record_type(record_type: u16) -> bool {
    matches!(record_type, 43 | 46 | 47 | 48 | 50 | 51 | 59 | 60)
}

/// Parses and validates a DNS query. Only opcode 0, class IN and A/AAAA are
/// accepted. Additional records (for example EDNS OPT) are bounded by the
/// message-size limit and validated structurally.
pub fn parse_query(message: &[u8]) -> Result<DnsMessage> {
    let parsed = parse_message(message)?;
    if parsed.is_response {
        return Err(DnsError::NotAQuery);
    }
    if parsed.answer_count != 0 {
        return Err(DnsError::QueryContainsAnswers);
    }
    Ok(parsed)
}

/// Parses and validates a DNS response with one A/AAAA question.
pub fn parse_response(message: &[u8]) -> Result<DnsMessage> {
    let parsed = parse_message(message)?;
    if !parsed.is_response {
        return Err(DnsError::NotAResponse);
    }
    if u16::from_be_bytes([message[2], message[3]]) & 0x0200 != 0 {
        return Err(DnsError::TruncatedResponse);
    }
    Ok(parsed)
}

/// Validates the response envelope before traversing its resource-record body.
/// Identity mismatches remain ignorable UDP noise; only a response belonging
/// to `query` can fail the current attempt because its TC flag is set.
pub(crate) fn validate_response_identity(query: &DnsMessage, response: &[u8]) -> Result<()> {
    let parsed = parse_question_header(response, false)?;
    if parsed.flags & 0x8000 == 0 {
        return Err(DnsError::NotAResponse);
    }
    if parsed.id != query.id || parsed.question != query.question {
        return Err(DnsError::ResponseMismatch);
    }
    if parsed.flags & 0x0200 != 0 {
        return Err(DnsError::TruncatedResponse);
    }
    Ok(())
}

fn parse_message(message: &[u8]) -> Result<DnsMessage> {
    let ParsedQuestionHeader {
        id,
        flags,
        answer_count,
        authority_count,
        additional_count,
        question,
        records_offset,
    } = parse_question_header(message, true)?;

    let mut cursor = records_offset;
    let mut answers = Vec::with_capacity(usize::from(answer_count).min(MAX_RESPONSE_RECORDS));
    for _ in 0..answer_count {
        if let Some(record) = parse_record(message, &mut cursor)? {
            answers.push(record);
        }
    }
    for _ in 0..authority_count {
        parse_record(message, &mut cursor)?;
    }
    for _ in 0..additional_count {
        parse_record(message, &mut cursor)?;
    }
    if cursor != message.len() {
        return Err(DnsError::TrailingData);
    }

    Ok(DnsMessage {
        id,
        is_response: flags & 0x8000 != 0,
        authoritative: flags & 0x0400 != 0,
        recursion_desired: flags & 0x0100 != 0,
        recursion_available: flags & 0x0080 != 0,
        rcode: (flags & 0x000f) as u8,
        question,
        answers,
        answer_count,
    })
}

fn parse_question_header(
    message: &[u8],
    enforce_answer_limit: bool,
) -> Result<ParsedQuestionHeader> {
    let parsed = parse_wire_question_header_inner(message, enforce_answer_limit)?;
    let query_type = QueryType::from_wire(parsed.question.query_type)?;

    Ok(ParsedQuestionHeader {
        id: parsed.id,
        flags: parsed.flags,
        answer_count: parsed.answer_count,
        authority_count: parsed.authority_count,
        additional_count: parsed.additional_count,
        question: DnsQuestion {
            name: parsed.question.name,
            query_type,
        },
        records_offset: parsed.records_offset,
    })
}

fn parse_wire_question_header(message: &[u8]) -> Result<WireQuestionHeader> {
    parse_wire_question_header_inner(message, false)
}

fn parse_wire_question_header_inner(
    message: &[u8],
    enforce_answer_limit: bool,
) -> Result<WireQuestionHeader> {
    if message.len() > MAX_MESSAGE_SIZE {
        return Err(DnsError::MessageTooLarge);
    }
    if message.len() < DNS_HEADER_LEN {
        return Err(DnsError::Truncated);
    }

    let id = read_u16(message, 0)?;
    let flags = read_u16(message, 2)?;
    let opcode = (flags >> 11) & 0x0f;
    if opcode != 0 {
        return Err(DnsError::UnsupportedOpcode);
    }
    // AD and CD are defined; the single remaining Z bit must stay zero.
    if flags & 0x0040 != 0 {
        return Err(DnsError::ReservedFlag);
    }

    let question_count = read_u16(message, 4)?;
    let answer_count = read_u16(message, 6)?;
    let authority_count = read_u16(message, 8)?;
    let additional_count = read_u16(message, 10)?;
    if question_count != 1 {
        return Err(DnsError::InvalidQuestionCount);
    }
    let record_count = usize::from(answer_count)
        .checked_add(usize::from(authority_count))
        .and_then(|count| count.checked_add(usize::from(additional_count)))
        .ok_or(DnsError::TooManyAnswers)?;
    if enforce_answer_limit && record_count > MAX_RESPONSE_RECORDS {
        return Err(DnsError::TooManyAnswers);
    }

    let mut cursor = DNS_HEADER_LEN;
    let (question_name, consumed) = decode_name(message, cursor)?;
    if question_name.is_empty() {
        return Err(DnsError::InvalidName);
    }
    cursor = cursor.checked_add(consumed).ok_or(DnsError::Truncated)?;
    let query_type = read_u16(message, cursor)?;
    cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;
    let query_class = read_u16(message, cursor)?;
    if query_class != CLASS_IN {
        return Err(DnsError::UnsupportedQuestionClass);
    }
    cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;

    Ok(WireQuestionHeader {
        id,
        flags,
        answer_count,
        authority_count,
        additional_count,
        question: WireQuestion {
            name: question_name,
            query_type,
            query_class,
        },
        records_offset: cursor,
    })
}

fn scan_record(message: &[u8], cursor: &mut usize) -> Result<ScannedRecord> {
    let (owner, consumed) = decode_name(message, *cursor)?;
    *cursor = cursor.checked_add(consumed).ok_or(DnsError::Truncated)?;
    let record_type = read_u16(message, *cursor)?;
    *cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;
    let record_class = read_u16(message, *cursor)?;
    *cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;
    let ttl_offset = u16::try_from(*cursor).map_err(|_| DnsError::InvalidRecord)?;
    let ttl = read_u32(message, *cursor)?;
    *cursor = cursor.checked_add(4).ok_or(DnsError::Truncated)?;
    let data_len = usize::from(read_u16(message, *cursor)?);
    *cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;
    let data_start = u16::try_from(*cursor).map_err(|_| DnsError::InvalidRecord)?;
    *cursor = cursor
        .checked_add(data_len)
        .filter(|end| *end <= message.len())
        .ok_or(DnsError::Truncated)?;
    let data_end = u16::try_from(*cursor).map_err(|_| DnsError::InvalidRecord)?;
    Ok(ScannedRecord {
        owner,
        record_type,
        record_class,
        ttl,
        ttl_offset,
        data_start,
        data_end,
    })
}

fn validate_edns_options(message: &[u8], start: usize, end: usize) -> Result<()> {
    let mut cursor = start;
    while cursor < end {
        if end - cursor < 4 {
            return Err(DnsError::InvalidRecord);
        }
        read_u16(message, cursor)?; // option code
        cursor += 2;
        let option_len = usize::from(read_u16(message, cursor)?);
        cursor += 2;
        cursor = cursor
            .checked_add(option_len)
            .filter(|next| *next <= end)
            .ok_or(DnsError::InvalidRecord)?;
    }
    Ok(())
}

fn parse_record(message: &[u8], cursor: &mut usize) -> Result<Option<DnsRecord>> {
    let (name, consumed) = decode_name(message, *cursor)?;
    *cursor = cursor.checked_add(consumed).ok_or(DnsError::Truncated)?;
    let record_type = read_u16(message, *cursor)?;
    *cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;
    let class = read_u16(message, *cursor)?;
    *cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;
    let ttl = read_u32(message, *cursor)?;
    *cursor = cursor.checked_add(4).ok_or(DnsError::Truncated)?;
    let data_len = usize::from(read_u16(message, *cursor)?);
    *cursor = cursor.checked_add(2).ok_or(DnsError::Truncated)?;
    let data_start = *cursor;
    let data_end = data_start
        .checked_add(data_len)
        .filter(|end| *end <= message.len())
        .ok_or(DnsError::Truncated)?;

    let data = if class != CLASS_IN {
        None
    } else {
        match record_type {
            1 => {
                let octets: [u8; 4] = message[data_start..data_end]
                    .try_into()
                    .map_err(|_| DnsError::InvalidRecord)?;
                Some(RecordData::A(Ipv4Addr::from(octets)))
            }
            28 => {
                let octets: [u8; 16] = message[data_start..data_end]
                    .try_into()
                    .map_err(|_| DnsError::InvalidRecord)?;
                Some(RecordData::Aaaa(Ipv6Addr::from(octets)))
            }
            TYPE_CNAME => {
                let (target, cname_len) = decode_name(message, data_start)?;
                if target.is_empty() || cname_len != data_len {
                    return Err(DnsError::InvalidRecord);
                }
                Some(RecordData::Cname(target))
            }
            _ => None,
        }
    };
    *cursor = data_end;
    Ok(data.map(|data| DnsRecord { name, ttl, data }))
}

fn decode_name(message: &[u8], offset: usize) -> Result<(String, usize)> {
    if offset >= message.len() {
        return Err(DnsError::Truncated);
    }

    let mut cursor = offset;
    let mut consumed = 0_usize;
    let mut jumped = false;
    let mut jumps = 0_usize;
    let mut visited = [usize::MAX; MAX_COMPRESSION_JUMPS + 1];
    let mut visited_len = 1_usize;
    visited[0] = offset;
    let mut output = String::new();

    loop {
        let length = *message.get(cursor).ok_or(DnsError::Truncated)?;
        match length & 0xc0 {
            0xc0 => {
                let next = *message.get(cursor + 1).ok_or(DnsError::Truncated)?;
                let target = (usize::from(length & 0x3f) << 8) | usize::from(next);
                if target >= message.len() {
                    return Err(DnsError::Truncated);
                }
                if visited[..visited_len].contains(&target) {
                    return Err(DnsError::CompressionPointerLoop);
                }
                if jumps >= MAX_COMPRESSION_JUMPS {
                    return Err(DnsError::TooManyCompressionJumps);
                }
                visited[visited_len] = target;
                visited_len += 1;
                jumps += 1;
                if !jumped {
                    consumed = consumed.checked_add(2).ok_or(DnsError::Truncated)?;
                }
                cursor = target;
                jumped = true;
            }
            0x00 => {
                let label_len = usize::from(length);
                if label_len == 0 {
                    if !jumped {
                        consumed = consumed.checked_add(1).ok_or(DnsError::Truncated)?;
                    }
                    break;
                }
                if label_len > 63 {
                    return Err(DnsError::InvalidName);
                }
                let label_start = cursor.checked_add(1).ok_or(DnsError::Truncated)?;
                let label_end = label_start
                    .checked_add(label_len)
                    .filter(|end| *end <= message.len())
                    .ok_or(DnsError::Truncated)?;
                let label = &message[label_start..label_end];
                if !label.iter().copied().all(valid_label_byte) {
                    return Err(DnsError::InvalidName);
                }
                let separator = usize::from(!output.is_empty());
                if output
                    .len()
                    .checked_add(separator + label_len)
                    .filter(|length| *length <= MAX_NAME_LEN)
                    .is_none()
                {
                    return Err(DnsError::NameTooLong);
                }
                if separator != 0 {
                    output.push('.');
                }
                // `valid_label_byte` guarantees ASCII and therefore UTF-8.
                output.extend(
                    label
                        .iter()
                        .map(|byte| char::from(byte.to_ascii_lowercase())),
                );
                if !jumped {
                    consumed = consumed
                        .checked_add(1 + label_len)
                        .ok_or(DnsError::Truncated)?;
                }
                cursor = label_end;
            }
            _ => return Err(DnsError::InvalidName),
        }
    }

    Ok((output, consumed))
}

fn read_u16(message: &[u8], offset: usize) -> Result<u16> {
    let bytes: [u8; 2] = message
        .get(offset..offset.saturating_add(2))
        .ok_or(DnsError::Truncated)?
        .try_into()
        .map_err(|_| DnsError::Truncated)?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_u32(message: &[u8], offset: usize) -> Result<u32> {
    let bytes: [u8; 4] = message
        .get(offset..offset.saturating_add(4))
        .ok_or(DnsError::Truncated)?
        .try_into()
        .map_err(|_| DnsError::Truncated)?;
    Ok(u32::from_be_bytes(bytes))
}

fn encode_name(name: &str, output: &mut Vec<u8>) {
    for label in name.split('.') {
        output.push(label.len() as u8);
        output.extend_from_slice(label.as_bytes());
    }
    output.push(0);
}

fn encode_wire_question(question: &WireQuestion) -> Box<[u8]> {
    let mut wire = Vec::with_capacity(question.name.len() + 6);
    encode_name(&question.name, &mut wire);
    wire.extend_from_slice(&question.query_type.to_be_bytes());
    wire.extend_from_slice(&question.query_class.to_be_bytes());
    wire.into_boxed_slice()
}

/// Normalizes an ASCII/IDNA A-label DNS name for matching and cache keys.
/// A single trailing root dot is accepted but not retained.
pub fn canonicalize_name(name: &str) -> Result<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return Err(DnsError::InvalidName);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(DnsError::NameTooLong);
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label.as_bytes().iter().copied().all(valid_label_byte)
        {
            return Err(DnsError::InvalidName);
        }
    }
    Ok(name.to_ascii_lowercase())
}

fn valid_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

#[must_use]
pub const fn clamp_ttl(ttl: u32) -> u32 {
    if ttl < MIN_TTL_SECS {
        MIN_TTL_SECS
    } else if ttl > MAX_TTL_SECS {
        MAX_TTL_SECS
    } else {
        ttl
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheValue {
    Positive(Vec<IpAddr>),
    /// `rcode == 0` represents a NODATA response; other values retain the
    /// four-bit DNS response code.
    Negative {
        rcode: u8,
    },
}

/// Internal lookup state; the current public cache getters remain fresh-only.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CacheLookup<T> {
    Fresh(T),
    Stale(T),
    Miss,
}

impl<T> CacheLookup<T> {
    fn into_fresh(self) -> Option<T> {
        match self {
            Self::Fresh(value) => Some(value),
            Self::Stale(_) | Self::Miss => None,
        }
    }

    fn map<U>(self, convert: impl FnOnce(T) -> U) -> CacheLookup<U> {
        match self {
            Self::Fresh(value) => CacheLookup::Fresh(convert(value)),
            Self::Stale(value) => CacheLookup::Stale(convert(value)),
            Self::Miss => CacheLookup::Miss,
        }
    }
}

/// Single-owner result cache with a shared count for typed and opaque questions.
/// Lookups, recency updates and capacity eviction use a hash index and linked
/// slots; payloads remain bounded by their respective address/wire budgets.
#[derive(Debug)]
pub struct DnsCache {
    store: cache::Store,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(MAX_CACHE_ENTRIES)
    }

    #[must_use]
    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        Self {
            store: cache::Store::new(max_entries),
        }
    }

    #[must_use]
    pub(crate) fn with_algorithm(
        max_entries: usize,
        algorithm: crate::config::DnsCacheAlgorithm,
    ) -> Self {
        Self {
            store: cache::Store::with_algorithm(max_entries, algorithm),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.store.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&mut self) {
        self.store.clear();
    }

    pub fn get(&mut self, name: &str, query_type: QueryType, now: Instant) -> Option<CacheValue> {
        self.get_with_ttl(name, query_type, now)
            .map(|(value, _remaining_ttl)| value)
    }

    /// Hits refresh recency without extending the entry's own expiry.
    pub fn get_with_ttl(
        &mut self,
        name: &str,
        query_type: QueryType,
        now: Instant,
    ) -> Option<(CacheValue, u32)> {
        self.lookup_with_ttl(name, query_type, now, false)
            .into_fresh()
    }

    pub(crate) fn lookup_with_ttl(
        &mut self,
        name: &str,
        query_type: QueryType,
        now: Instant,
        allow_stale: bool,
    ) -> CacheLookup<(CacheValue, u32)> {
        let Ok(name) = canonicalize_name(name) else {
            return CacheLookup::Miss;
        };
        let key = cache::Key::Address(name, query_type);
        self.store
            .lookup(&key, now, allow_stale)
            .map(|(value, expires_at)| {
                let cache::Value::Address(value) = value else {
                    unreachable!("typed cache key has a typed payload");
                };
                (
                    value.clone(),
                    if expires_at <= now {
                        1
                    } else {
                        remaining_ttl(expires_at, now)
                    },
                )
            })
    }

    pub fn insert_positive(
        &mut self,
        name: &str,
        query_type: QueryType,
        addresses: &[IpAddr],
        ttl: u32,
        now: Instant,
    ) -> Result<()> {
        if addresses.is_empty() {
            return Err(DnsError::EmptyCacheValue);
        }
        if addresses.len() > MAX_ANSWERS {
            return Err(DnsError::TooManyCacheAddresses);
        }
        if addresses.iter().any(|address| {
            !matches!(
                (query_type, address),
                (QueryType::A, IpAddr::V4(_)) | (QueryType::Aaaa, IpAddr::V6(_))
            )
        }) {
            return Err(DnsError::AddressFamilyMismatch);
        }
        self.insert(
            name,
            query_type,
            CacheValue::Positive(addresses.to_vec()),
            ttl,
            now,
        )
    }

    pub fn insert_negative(
        &mut self,
        name: &str,
        query_type: QueryType,
        rcode: u8,
        now: Instant,
    ) -> Result<()> {
        if rcode > 0x0f {
            return Err(DnsError::InvalidRcode);
        }
        self.insert(
            name,
            query_type,
            CacheValue::Negative { rcode },
            NEGATIVE_TTL_SECS,
            now,
        )
    }

    fn insert(
        &mut self,
        name: &str,
        query_type: QueryType,
        value: CacheValue,
        ttl: u32,
        now: Instant,
    ) -> Result<()> {
        let stale_eligible = matches!(value, CacheValue::Positive(_)) && ttl != 0;
        self.store.insert(
            cache::Key::Address(canonicalize_name(name)?, query_type),
            cache::Value::Address(value),
            expiry(now, clamp_ttl(ttl)),
            now,
            stale_eligible,
        )
    }

    fn refresh_key(query: &ClassifiedDnsQuery) -> cache::Key {
        if let DnsQueryKind::Address(kind) = query.kind
            && !query.needs_wire_cache
        {
            cache::Key::Address(query.question.name.clone(), kind)
        } else {
            cache::Key::Opaque(query.question.clone(), query.semantics_digest)
        }
    }

    pub(crate) fn reserve_refresh(
        &mut self,
        query: &ClassifiedDnsQuery,
        now: Instant,
        backoff: Duration,
    ) -> bool {
        self.store
            .reserve_refresh(&Self::refresh_key(query), now, backoff)
    }

    pub(crate) fn finish_refresh(
        &mut self,
        query: &ClassifiedDnsQuery,
        now: Instant,
        backoff: Duration,
    ) {
        self.store
            .finish_refresh(&Self::refresh_key(query), now, backoff);
    }

    /// An opaque hit restores the caller's ID/RD and remaining record TTLs.
    pub(crate) fn get_opaque(
        &mut self,
        query: &ClassifiedDnsQuery,
        now: Instant,
    ) -> Option<Vec<u8>> {
        if !query.is_opaque() {
            return None;
        }
        self.get_wire(query, now)
    }

    pub(crate) fn get_wire(&mut self, query: &ClassifiedDnsQuery, now: Instant) -> Option<Vec<u8>> {
        self.lookup_wire(query, now, false).into_fresh()
    }

    pub(crate) fn lookup_wire(
        &mut self,
        query: &ClassifiedDnsQuery,
        now: Instant,
        allow_stale: bool,
    ) -> CacheLookup<Vec<u8>> {
        let key = cache::Key::Opaque(query.question.clone(), query.semantics_digest);
        self.store
            .lookup(&key, now, allow_stale)
            .map(|(value, expires_at)| {
                let cache::Value::Opaque {
                    wire, ttl_offsets, ..
                } = value
                else {
                    unreachable!("wire cache key has a wire payload");
                };
                let mut wire = wire.to_vec();
                wire[..2].copy_from_slice(&query.id.to_be_bytes());
                let mut flags = u16::from_be_bytes([wire[2], wire[3]]);
                if query.recursion_desired {
                    flags |= 0x0100;
                } else {
                    flags &= !0x0100;
                }
                wire[2..4].copy_from_slice(&flags.to_be_bytes());
                let ttl = if expires_at <= now {
                    1
                } else {
                    remaining_ttl(expires_at, now)
                }
                .to_be_bytes();
                for offset in ttl_offsets {
                    let offset = usize::from(*offset);
                    wire[offset..offset + 4].copy_from_slice(&ttl);
                }
                wire
            })
    }

    /// Opaque payloads share the role's result count while retaining their own
    /// 64-response, 256 KiB, 4096-byte and 64-record safety boundaries.
    pub(crate) fn insert_opaque(
        &mut self,
        response: &ValidatedOpaqueResponse,
        now: Instant,
    ) -> bool {
        let Some(lifetime_secs) = response.cache_policy.lifetime_secs() else {
            return false;
        };
        let Some(accounted_bytes) = opaque_entry_accounted_bytes(response) else {
            return false;
        };
        if response.wire.len() > MAX_OPAQUE_CACHE_ENTRY_BYTES
            || accounted_bytes > MAX_OPAQUE_CACHE_BYTES
            || response.ttl_offsets.len() > MAX_OPAQUE_RECORDS
        {
            return false;
        }
        self.store
            .insert(
                cache::Key::Opaque(response.question.clone(), response.semantics_digest),
                cache::Value::Opaque {
                    wire: response.wire.clone(),
                    ttl_offsets: response.ttl_offsets.clone(),
                    accounted_bytes,
                },
                expiry(now, lifetime_secs),
                now,
                response.stale_eligible,
            )
            .is_ok()
    }
}

fn remaining_ttl(expires_at: Instant, now: Instant) -> u32 {
    expires_at
        .saturating_duration_since(now)
        .as_secs()
        .min(u64::from(u32::MAX)) as u32
}

fn opaque_entry_accounted_bytes(response: &ValidatedOpaqueResponse) -> Option<usize> {
    response
        .wire
        .len()
        .checked_add(response.question.name.len())?
        .checked_add(4)? // qtype + qclass
        .checked_add(response.semantics_digest.len())?
        .checked_add(
            response
                .ttl_offsets
                .len()
                .checked_mul(std::mem::size_of::<u16>())?,
        )?
        .checked_add(cache::opaque_metadata_bytes())
}

/// Standalone opaque-only view of the same bounded result store.
/// Runtime roles use DnsCache directly so all question types share capacity.
#[derive(Debug)]
pub struct OpaqueDnsCache {
    cache: DnsCache,
}

impl Default for OpaqueDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OpaqueDnsCache {
    #[must_use]
    pub fn new() -> Self {
        Self {
            cache: DnsCache::with_max_entries(MAX_OPAQUE_CACHE_ENTRIES),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.cache.store.opaque_len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub const fn retained_bytes(&self) -> usize {
        self.cache.store.opaque_bytes()
    }

    pub fn clear(&mut self) {
        self.cache.clear();
    }

    pub fn get(&mut self, query: &ClassifiedDnsQuery, now: Instant) -> Option<Vec<u8>> {
        self.cache.get_opaque(query, now)
    }

    pub fn insert(&mut self, response: &ValidatedOpaqueResponse, now: Instant) -> bool {
        self.cache.insert_opaque(response, now)
    }
}

#[derive(Debug)]
struct RedirHostEntry {
    address: IpAddr,
    domain: String,
    expires_at: Instant,
    sequence: u64,
}

/// Fixed-capacity reverse hint table used by redir-host routing. This is not a
/// general reverse-DNS cache: values are only populated from successful
/// forward lookups handled by the local DNS runtime.
#[derive(Debug)]
pub struct RedirHostHints {
    entries: Vec<RedirHostEntry>,
    max_entries: usize,
    next_sequence: u64,
}

impl Default for RedirHostHints {
    fn default() -> Self {
        Self::new()
    }
}

impl RedirHostHints {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(MAX_REDIR_HOST_ENTRIES)
    }

    #[must_use]
    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        assert!(
            max_entries != 0,
            "redir-host hint capacity must be non-zero"
        );
        Self {
            entries: Vec::new(),
            max_entries,
            next_sequence: 0,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn get(&mut self, address: IpAddr, now: Instant) -> Option<String> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.address == address)?;
        if self.entries[index].expires_at <= now {
            self.entries.swap_remove(index);
            return None;
        }
        Some(self.entries[index].domain.clone())
    }

    pub fn insert(&mut self, address: IpAddr, domain: &str, ttl: u32, now: Instant) -> Result<()> {
        let domain = canonicalize_name(domain)?;
        self.remove_expired(now);
        let expires_at = expiry(now, clamp_ttl(ttl));
        let sequence = self.take_sequence();

        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.address == address)
        {
            *entry = RedirHostEntry {
                address,
                domain,
                expires_at,
                sequence,
            };
            return Ok(());
        }

        if self.entries.len() >= self.max_entries {
            let index = eviction_index(&self.entries, |entry| (entry.expires_at, entry.sequence));
            self.entries.swap_remove(index);
        }
        reserve_entry_slot(&mut self.entries, self.max_entries)?;
        self.entries.push(RedirHostEntry {
            address,
            domain,
            expires_at,
            sequence,
        });
        debug_assert!(self.entries.len() <= self.max_entries);
        Ok(())
    }

    fn remove_expired(&mut self, now: Instant) {
        self.entries.retain(|entry| entry.expires_at > now);
    }

    fn take_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        sequence
    }
}

fn expiry(now: Instant, ttl: u32) -> Instant {
    now.checked_add(Duration::from_secs(u64::from(ttl)))
        .unwrap_or(now)
}

fn reserve_entry_slot<T>(entries: &mut Vec<T>, max_entries: usize) -> Result<()> {
    if entries.len() >= max_entries {
        return Err(DnsError::CacheAllocation);
    }
    if entries.len() != entries.capacity() {
        return Ok(());
    }

    // Grow geometrically, but never request storage beyond the logical cache
    // limit. This keeps construction lazy without reallocating for every
    // inserted record.
    let remaining = max_entries - entries.len();
    let growth = entries.capacity().max(8).min(remaining);
    entries
        .try_reserve_exact(growth)
        .map_err(|_| DnsError::CacheAllocation)
}

fn eviction_index<T, F>(entries: &[T], key: F) -> usize
where
    F: Fn(&T) -> (Instant, u64),
{
    entries
        .iter()
        .enumerate()
        .min_by_key(|(_, entry)| key(entry))
        .map_or(0, |(index, _)| index)
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
