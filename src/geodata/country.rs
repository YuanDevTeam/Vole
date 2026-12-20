//! Verified country MMDBs with streaming 64 KiB block-cached verification and
//! selective compact CIDR projection across Meta, MaxMind, and Sing schemas.

use std::{
    fmt,
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::IpAddr,
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use maxminddb::Reader;
use serde::{
    Deserialize,
    de::{self, SeqAccess, Visitor},
};

use super::{
    AllocationLedger, Cidr4, Cidr6, Code, GeoDataError, GeoDataKind, IpCategory, compact_v4,
    compact_v6, compact_vec, ensure_vec_capacity, open_asset_path, selector_code,
};

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const METADATA_MAX_SCAN_BYTES: usize = 128 * 1024 + METADATA_MARKER.len();
const DATA_SECTION_SEPARATOR_SIZE: usize = 16;
const MAX_STREAMING_DATA_SECTION_BYTES: usize = 2 * 1024 * 1024;
const MAX_SKIP_DEPTH: u16 = 128;
const DECODED_CACHE_SLOTS: usize = 4096;

// 64 KiB fixed block cache (8 x 8 KiB LRU slots): matches Vole's streaming DAT
// read budget while achieving ~1.00x sequential I/O on DFS-ordered MMDB trees.
const BLOCK_SIZE: usize = 8 * 1024;
const CACHE_SLOTS: usize = 8;

const TYPE_EXTENDED: usize = 0;
const TYPE_POINTER: usize = 1;
const TYPE_STRING: usize = 2;
const TYPE_DOUBLE: usize = 3;
const TYPE_BYTES: usize = 4;
const TYPE_UINT16: usize = 5;
const TYPE_UINT32: usize = 6;
const TYPE_MAP: usize = 7;
const TYPE_INT32: usize = 8;
const TYPE_UINT64: usize = 9;
const TYPE_UINT128: usize = 10;
const TYPE_ARRAY: usize = 11;
const TYPE_BOOL: usize = 14;
const TYPE_FLOAT: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    MaxMind,
    Sing,
    Meta,
}

impl Format {
    fn parse(value: &str) -> Self {
        match value {
            "sing-geoip" => Self::Sing,
            "Meta-geoip0" => Self::Meta,
            _ => Self::MaxMind,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MmdbLayout {
    format: Format,
    ipv6: bool,
    node_count: usize,
    record_size: u16,
    node_byte_size: usize,
    tree_bytes: usize,
    pointer_base: usize,
    data_section_len: usize,
    file_len: usize,
}

pub(super) struct CountryDb {
    storage: Storage,
    selectors: Vec<String>,
    capacity: usize,
}

#[derive(Debug, Clone, Copy)]
struct V4Alias {
    prefix: u128,
    len: u8,
}

impl V4Alias {
    #[inline]
    fn extract_v4(self, addr: u128) -> Option<u32> {
        let mask = if self.len == 0 {
            0
        } else {
            !0_u128 << (128 - self.len)
        };
        if (addr & mask) == self.prefix {
            let shift = 128 - usize::from(self.len) - 32;
            Some((addr >> shift) as u32)
        } else {
            None
        }
    }
}

enum Storage {
    Reader {
        reader: Reader<Vec<u8>>,
        format: Format,
    },
    Projected {
        categories: Vec<IpCategory>,
        v4_aliases: Vec<V4Alias>,
        ipv6: bool,
    },
}

impl CountryDb {
    pub(super) fn load(path: &Path, selectors: &[String]) -> Result<Self, GeoDataError> {
        let (mut file, raw_len) = open_asset_path(path)?;
        let file_len = usize::try_from(raw_len)
            .map_err(|_| GeoDataError::AllocationFailed { bytes: usize::MAX })?;
        let mut source = FileMmdbSource::new(&mut file, file_len, path)?;
        let (layout, data_section) = read_and_verify_header(&mut source)?;
        let Some(data_section) = data_section else {
            // Rare DB with > 2 MiB data section: fall back to full owned buffer.
            drop(source);
            return load_full_reader_fallback(&mut file, file_len, path, layout.format, selectors);
        };
        let (stored, selector_capacity) = prepare_selectors(selectors)?;
        let mut categories = init_categories(&stored)?;
        let projected = walk_tree(
            &mut source,
            layout,
            &data_section,
            true,
            Some(&mut categories),
        )?;
        drop(data_section);
        drop(source);
        finish_country_db(
            &mut file,
            file_len,
            path,
            layout,
            stored,
            selector_capacity,
            projected,
        )
    }

    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(super) fn available(&self, selector: &str) -> bool {
        self.selectors
            .binary_search_by(|value| {
                value
                    .bytes()
                    .cmp(selector.bytes().map(|byte| byte.to_ascii_lowercase()))
            })
            .is_ok()
    }

    pub(super) fn matches(&self, selector: &str, address: IpAddr) -> bool {
        if !self.available(selector) {
            return false;
        }
        let code = selector_code(selector);
        let (reader, format) = match &self.storage {
            Storage::Reader { reader, format } => (reader, format),
            Storage::Projected {
                categories,
                v4_aliases,
                ipv6,
            } => {
                // Reader rejects IPv6 queries against IPv4-only databases,
                // including inverse selectors. This is not a no-record result.
                if !ipv6 && address.is_ipv6() {
                    return false;
                }
                let lookup_addr = match address {
                    IpAddr::V6(v6) if !v4_aliases.is_empty() => {
                        let bits = u128::from(v6);
                        v4_aliases
                            .iter()
                            .find_map(|alias| alias.extract_v4(bits))
                            .map_or(address, |v4| IpAddr::V4(std::net::Ipv4Addr::from(v4)))
                    }
                    _ => address,
                };
                let matched = categories
                    .binary_search_by(|category| category.code.cmp_str(code))
                    .ok()
                    .is_some_and(|at| categories[at].matches(lookup_addr));
                return matched != selector.starts_with('!');
            }
        };
        let Ok(record) = reader.lookup(address) else {
            return false;
        };
        let matched = match format {
            Format::MaxMind => {
                match record.decode_path::<&str>(&maxminddb::path!["country", "iso_code"]) {
                    Ok(value) => value.is_some_and(|value| value.eq_ignore_ascii_case(code)),
                    Err(_) => return false,
                }
            }
            Format::Sing => match record.decode::<&str>() {
                Ok(value) => value.is_some_and(|value| canonical_code_matches(value, code)),
                Err(_) => return false,
            },
            Format::Meta => match record.decode::<BorrowedCodes<'_>>() {
                Ok(Some(BorrowedCodes::One(value))) => canonical_code_matches(value, code),
                Ok(Some(BorrowedCodes::Many(values))) => values
                    .iter()
                    .any(|value| canonical_code_matches(value, code)),
                Ok(None) => false,
                Err(_) => return false,
            },
        };
        matched != selector.starts_with('!')
    }
}

// Only string references are materialized for Meta's multi-code records when
// falling back to Reader.
enum BorrowedCodes<'a> {
    One(&'a str),
    Many(Vec<&'a str>),
}

impl<'de> Deserialize<'de> for BorrowedCodes<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CodesVisitor;
        impl<'de> Visitor<'de> for CodesVisitor {
            type Value = BorrowedCodes<'de>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a country code or an array of country codes")
            }
            fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(BorrowedCodes::One(value))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<&'de str>()? {
                    values
                        .try_reserve(1)
                        .map_err(|_| de::Error::custom("country code allocation failed"))?;
                    values.push(value);
                }
                Ok(BorrowedCodes::Many(values))
            }
        }
        deserializer.deserialize_any(CodesVisitor)
    }
}

/// Verified candidate pinned to an open file descriptor plus the bounded
/// (<= 2 MiB) streaming data section, avoiding full MMDB retention across
/// old-reader drain.
pub(super) struct CountryCandidate {
    file: File,
    path: std::path::PathBuf,
    layout: MmdbLayout,
    data_section: Option<Vec<u8>>,
}

impl CountryCandidate {
    pub(super) fn load(path: &Path) -> Result<Self, GeoDataError> {
        let (mut file, raw_len) = open_asset_path(path)?;
        let file_len = usize::try_from(raw_len)
            .map_err(|_| GeoDataError::AllocationFailed { bytes: usize::MAX })?;
        let mut source = FileMmdbSource::new(&mut file, file_len, path)?;
        let (layout, data_section) = read_and_verify_header(&mut source)?;
        if let Some(ref data) = data_section {
            let _ = walk_tree(&mut source, layout, data, true, None)?;
        } else {
            drop(source);
            let mut full = read_full_file(&mut file, file_len, path)?;
            verify_country_mmdb(&mut full)?;
        }
        Ok(Self {
            file,
            path: path.to_path_buf(),
            layout,
            data_section,
        })
    }

    pub(super) fn into_database(mut self, selectors: &[String]) -> Result<CountryDb, GeoDataError> {
        let Some(data_section) = self.data_section.take() else {
            return load_full_reader_fallback(
                &mut self.file,
                self.layout.file_len,
                &self.path,
                self.layout.format,
                selectors,
            );
        };
        let (stored, selector_capacity) = prepare_selectors(selectors)?;
        let mut categories = init_categories(&stored)?;
        let projected = {
            let mut source = FileMmdbSource::new(&mut self.file, self.layout.file_len, &self.path)?;
            walk_tree(
                &mut source,
                self.layout,
                &data_section,
                false,
                Some(&mut categories),
            )?
        };
        drop(data_section);
        finish_country_db(
            &mut self.file,
            self.layout.file_len,
            &self.path,
            self.layout,
            stored,
            selector_capacity,
            projected,
        )
    }
}

fn prepare_selectors(selectors: &[String]) -> Result<(Vec<String>, usize), GeoDataError> {
    let mut stored = Vec::new();
    stored
        .try_reserve_exact(selectors.len())
        .map_err(|_| GeoDataError::AllocationFailed {
            bytes: selectors
                .len()
                .saturating_mul(std::mem::size_of::<String>()),
        })?;
    for selector in selectors {
        let mut value = String::new();
        value
            .try_reserve_exact(selector.len())
            .map_err(|_| GeoDataError::AllocationFailed {
                bytes: selector.len(),
            })?;
        value.push_str(selector);
        stored.push(value);
    }
    stored.sort_unstable();
    let selector_capacity = stored
        .iter()
        .fold(
            stored.capacity().checked_mul(std::mem::size_of::<String>()),
            |total, value| total.and_then(|total| total.checked_add(value.capacity())),
        )
        .ok_or(GeoDataError::AllocationFailed { bytes: usize::MAX })?;
    Ok((stored, selector_capacity))
}

fn init_categories(stored: &[String]) -> Result<Vec<IpCategory>, GeoDataError> {
    let mut categories = Vec::new();
    let mut ledger = AllocationLedger::default();
    for selector in stored {
        let code = Code::parse(GeoDataKind::GeoIp, selector_code(selector).as_bytes())?;
        ensure_vec_capacity(&mut categories, 1, &mut ledger)?;
        categories.push(IpCategory {
            code,
            v4: Vec::new(),
            v6: Vec::new(),
            selectors: Vec::new(),
        });
    }
    categories.sort_unstable_by_key(|category| category.code);
    categories.dedup_by_key(|category| category.code);
    compact_vec(&mut categories, &mut ledger)?;
    Ok(categories)
}

fn finish_country_db(
    file: &mut File,
    file_len: usize,
    path: &Path,
    layout: MmdbLayout,
    stored: Vec<String>,
    selector_capacity: usize,
    projected: Option<(Vec<IpCategory>, Vec<V4Alias>, usize)>,
) -> Result<CountryDb, GeoDataError> {
    let (storage, capacity) = match projected {
        Some((categories, v4_aliases, capacity)) => (
            Storage::Projected {
                categories,
                v4_aliases,
                ipv6: layout.ipv6,
            },
            capacity,
        ),
        None => {
            let bytes = read_full_file(file, file_len, path)?;
            let capacity = bytes.capacity();
            let reader = Reader::from_source(bytes).map_err(|_| invalid("invalid country MMDB"))?;
            (
                Storage::Reader {
                    reader,
                    format: layout.format,
                },
                capacity,
            )
        }
    };
    let capacity = capacity
        .checked_add(selector_capacity)
        .ok_or(GeoDataError::AllocationFailed { bytes: usize::MAX })?;
    Ok(CountryDb {
        storage,
        selectors: stored,
        capacity,
    })
}

fn load_full_reader_fallback(
    file: &mut File,
    file_len: usize,
    path: &Path,
    format: Format,
    selectors: &[String],
) -> Result<CountryDb, GeoDataError> {
    let mut bytes = read_full_file(file, file_len, path)?;
    verify_country_mmdb(&mut bytes)?;
    let (stored, selector_capacity) = prepare_selectors(selectors)?;
    let capacity = bytes.capacity();
    let reader = Reader::from_source(bytes).map_err(|_| invalid("invalid country MMDB"))?;
    let capacity = capacity
        .checked_add(selector_capacity)
        .ok_or(GeoDataError::AllocationFailed { bytes: usize::MAX })?;
    Ok(CountryDb {
        storage: Storage::Reader { reader, format },
        selectors: stored,
        capacity,
    })
}

fn read_full_file(file: &mut File, file_len: usize, path: &Path) -> Result<Vec<u8>, GeoDataError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| GeoDataError::Io {
            path: path.into(),
            source,
        })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(file_len)
        .map_err(|_| GeoDataError::AllocationFailed { bytes: file_len })?;
    bytes.resize(file_len, 0);
    file.read_exact(&mut bytes)
        .map_err(|source| GeoDataError::Io {
            path: path.into(),
            source,
        })?;
    Ok(bytes)
}

/// Validates an in-memory country MMDB without modifying or reallocating `bytes`.
/// Accepts empty `description` maps only for `sing-geoip` and `Meta-geoip0`.
pub(super) fn verify_country_mmdb(bytes: &mut Vec<u8>) -> Result<(), GeoDataError> {
    verify_country_mmdb_slice(bytes.as_slice())
}

fn verify_country_mmdb_slice(bytes: &[u8]) -> Result<(), GeoDataError> {
    let mut source = SliceMmdbSource(bytes);
    let (layout, data_section) = read_and_verify_header(&mut source)?;
    let data = match data_section {
        Some(ref owned) => owned.as_slice(),
        None => &bytes[layout.pointer_base..layout.pointer_base + layout.data_section_len],
    };
    let _ = walk_tree(&mut source, layout, data, true, None)?;
    Ok(())
}

trait MmdbSource {
    fn len(&self) -> usize;
    fn read_exact_at(&mut self, offset: usize, dst: &mut [u8]) -> Result<(), GeoDataError>;
    fn read_node(
        &mut self,
        layout: MmdbLayout,
        node: usize,
    ) -> Result<(usize, usize), GeoDataError>;
}

struct SliceMmdbSource<'a>(&'a [u8]);

impl MmdbSource for SliceMmdbSource<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn read_exact_at(&mut self, offset: usize, dst: &mut [u8]) -> Result<(), GeoDataError> {
        let end = offset
            .checked_add(dst.len())
            .filter(|&end| end <= self.0.len())
            .ok_or_else(|| invalid("country MMDB read out of bounds"))?;
        dst.copy_from_slice(&self.0[offset..end]);
        Ok(())
    }

    fn read_node(
        &mut self,
        layout: MmdbLayout,
        node: usize,
    ) -> Result<(usize, usize), GeoDataError> {
        let offset = node
            .checked_mul(layout.node_byte_size)
            .ok_or_else(|| invalid("country MMDB node offset overflow"))?;
        let end = offset
            .checked_add(layout.node_byte_size)
            .filter(|&end| end <= layout.tree_bytes)
            .ok_or_else(|| invalid("country MMDB node extends past search tree"))?;
        Ok(decode_node_bytes(&self.0[offset..end], layout.record_size))
    }
}

struct CacheSlot {
    block: usize,
    valid: usize,
    tick: u64,
}

struct FileMmdbSource<'a> {
    file: &'a mut File,
    file_len: usize,
    path: &'a Path,
    slots: [CacheSlot; CACHE_SLOTS],
    buffer: Vec<u8>,
    clock: u64,
}

impl<'a> FileMmdbSource<'a> {
    fn new(file: &'a mut File, file_len: usize, path: &'a Path) -> Result<Self, GeoDataError> {
        let total = CACHE_SLOTS * BLOCK_SIZE;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(total)
            .map_err(|_| GeoDataError::AllocationFailed { bytes: total })?;
        buffer.resize(total, 0);
        let slots = std::array::from_fn(|_| CacheSlot {
            block: usize::MAX,
            valid: 0,
            tick: 0,
        });
        Ok(Self {
            file,
            file_len,
            path,
            slots,
            buffer,
            clock: 0,
        })
    }

    fn slot_bytes(&self, idx: usize) -> &[u8] {
        let start = idx * BLOCK_SIZE;
        &self.buffer[start..start + BLOCK_SIZE]
    }

    fn load_block(&mut self, block: usize) -> Result<usize, GeoDataError> {
        self.clock = self.clock.wrapping_add(1);
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.block == block {
                slot.tick = self.clock;
                return Ok(idx);
            }
        }
        let victim = self
            .slots
            .iter()
            .enumerate()
            .min_by_key(|(_, slot)| slot.tick)
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        let offset = block
            .checked_mul(BLOCK_SIZE)
            .filter(|&offset| offset < self.file_len)
            .ok_or_else(|| invalid("country MMDB block out of bounds"))?;
        let to_read = (self.file_len - offset).min(BLOCK_SIZE);
        self.slots[victim].block = usize::MAX;
        self.slots[victim].valid = 0;
        self.file
            .seek(SeekFrom::Start(offset as u64))
            .map_err(|source| GeoDataError::Io {
                path: self.path.into(),
                source,
            })?;
        let start = victim * BLOCK_SIZE;
        self.file
            .read_exact(&mut self.buffer[start..start + to_read])
            .map_err(|source| GeoDataError::Io {
                path: self.path.into(),
                source,
            })?;
        self.slots[victim].block = block;
        self.slots[victim].valid = to_read;
        self.slots[victim].tick = self.clock;
        Ok(victim)
    }

    fn read_cached(&mut self, offset: usize, dst: &mut [u8]) -> Result<(), GeoDataError> {
        let end = offset
            .checked_add(dst.len())
            .filter(|&end| end <= self.file_len)
            .ok_or_else(|| invalid("country MMDB read out of bounds"))?;
        let mut cursor = offset;
        let mut written = 0;
        while cursor < end {
            let block = cursor / BLOCK_SIZE;
            let in_block = cursor % BLOCK_SIZE;
            let slot_idx = self.load_block(block)?;
            let avail = self.slots[slot_idx].valid.saturating_sub(in_block);
            let take = avail.min(end - cursor);
            if take == 0 {
                return Err(invalid("country MMDB unexpected EOF"));
            }
            dst[written..written + take]
                .copy_from_slice(&self.slot_bytes(slot_idx)[in_block..in_block + take]);
            cursor += take;
            written += take;
        }
        Ok(())
    }
}

impl MmdbSource for FileMmdbSource<'_> {
    fn len(&self) -> usize {
        self.file_len
    }

    fn read_exact_at(&mut self, offset: usize, dst: &mut [u8]) -> Result<(), GeoDataError> {
        let end = offset
            .checked_add(dst.len())
            .filter(|&end| end <= self.file_len)
            .ok_or_else(|| invalid("country MMDB read out of bounds"))?;
        if dst.len() <= BLOCK_SIZE / 2 {
            return self.read_cached(offset, dst);
        }
        self.file
            .seek(SeekFrom::Start(offset as u64))
            .map_err(|source| GeoDataError::Io {
                path: self.path.into(),
                source,
            })?;
        let _ = end;
        self.file
            .read_exact(dst)
            .map_err(|source| GeoDataError::Io {
                path: self.path.into(),
                source,
            })
    }

    fn read_node(
        &mut self,
        layout: MmdbLayout,
        node: usize,
    ) -> Result<(usize, usize), GeoDataError> {
        let offset = node
            .checked_mul(layout.node_byte_size)
            .ok_or_else(|| invalid("country MMDB node offset overflow"))?;
        let end = offset
            .checked_add(layout.node_byte_size)
            .filter(|&end| end <= layout.tree_bytes)
            .ok_or_else(|| invalid("country MMDB node extends past search tree"))?;
        let mut raw = [0_u8; 8];
        let buf = &mut raw[..layout.node_byte_size];
        let block = offset / BLOCK_SIZE;
        let in_block = offset % BLOCK_SIZE;
        if in_block + layout.node_byte_size <= BLOCK_SIZE {
            let slot_idx = self.load_block(block)?;
            if in_block + layout.node_byte_size > self.slots[slot_idx].valid {
                return Err(invalid("country MMDB unexpected EOF in search tree"));
            }
            buf.copy_from_slice(
                &self.slot_bytes(slot_idx)[in_block..in_block + layout.node_byte_size],
            );
        } else {
            let _ = end;
            self.read_cached(offset, buf)?;
        }
        Ok(decode_node_bytes(buf, layout.record_size))
    }
}

#[inline]
fn decode_node_bytes(bytes: &[u8], record_size: u16) -> (usize, usize) {
    match record_size {
        24 => {
            let left =
                ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
            let right =
                ((bytes[3] as usize) << 16) | ((bytes[4] as usize) << 8) | (bytes[5] as usize);
            (left, right)
        }
        28 => {
            let mid = bytes[3] as usize;
            let left = ((mid & 0xf0) << 20)
                | ((bytes[0] as usize) << 16)
                | ((bytes[1] as usize) << 8)
                | (bytes[2] as usize);
            let right = ((mid & 0x0f) << 24)
                | ((bytes[4] as usize) << 16)
                | ((bytes[5] as usize) << 8)
                | (bytes[6] as usize);
            (left, right)
        }
        32 => {
            let left = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            let right = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            (left, right)
        }
        _ => unreachable!("validated record_size"),
    }
}

fn read_and_verify_header<S: MmdbSource>(
    source: &mut S,
) -> Result<(MmdbLayout, Option<Vec<u8>>), GeoDataError> {
    let file_len = source.len();
    let scan_len = file_len.min(METADATA_MAX_SCAN_BYTES);
    let scan_start = file_len - scan_len;
    let mut tail = Vec::new();
    tail.try_reserve_exact(scan_len)
        .map_err(|_| GeoDataError::AllocationFailed { bytes: scan_len })?;
    tail.resize(scan_len, 0);
    source.read_exact_at(scan_start, &mut tail)?;

    let marker_rel = tail
        .windows(METADATA_MARKER.len())
        .rposition(|part| part == METADATA_MARKER)
        .ok_or_else(|| invalid("invalid country MMDB metadata boundary"))?;
    let marker_start = scan_start + marker_rel;
    let meta_rel = marker_rel + METADATA_MARKER.len();
    let metadata_bytes = &tail[meta_rel..];

    // Verify complete metadata value graph (including unknown fields and pointers).
    let mut meta_state = VerifyState::new(metadata_bytes.len())?;
    verify_value_at(metadata_bytes, 0, &mut meta_state)?;

    let meta = parse_metadata(metadata_bytes)?;
    drop(tail);

    if meta.binary_format_major_version != 2 {
        return Err(invalid("invalid country MMDB major version"));
    }
    if meta.ip_version != 4 && meta.ip_version != 6 {
        return Err(invalid("invalid country MMDB ip_version"));
    }
    if meta.node_count == 0 {
        return Err(invalid("invalid country MMDB node_count"));
    }
    if !matches!(meta.record_size, 24 | 28 | 32) {
        return Err(invalid("invalid country MMDB record_size"));
    }
    if UNIX_EPOCH
        .checked_add(Duration::from_secs(meta.build_epoch))
        .is_none()
    {
        return Err(invalid("invalid country MMDB build_epoch"));
    }
    if meta.database_type.is_empty() {
        return Err(invalid("invalid country MMDB database_type"));
    }
    let format = Format::parse(&meta.database_type);
    if meta.description_empty && !matches!(format, Format::Sing | Format::Meta) {
        return Err(invalid("invalid country MMDB description"));
    }

    let node_count = meta.node_count as usize;
    let node_byte_size = usize::from(meta.record_size) / 4;
    let tree_bytes = node_count
        .checked_mul(node_byte_size)
        .ok_or_else(|| invalid("invalid country MMDB search tree size"))?;
    let pointer_base = tree_bytes
        .checked_add(DATA_SECTION_SEPARATOR_SIZE)
        .ok_or_else(|| invalid("invalid country MMDB pointer base"))?;
    if pointer_base > marker_start {
        return Err(invalid("country MMDB search tree extends beyond metadata"));
    }

    let mut separator = [0_u8; DATA_SECTION_SEPARATOR_SIZE];
    source.read_exact_at(tree_bytes, &mut separator)?;
    if separator.iter().any(|&b| b != 0) {
        return Err(invalid("invalid country MMDB data section separator"));
    }

    let data_section_len = marker_start - pointer_base;
    let data_section = if data_section_len <= MAX_STREAMING_DATA_SECTION_BYTES {
        let mut data = Vec::new();
        data.try_reserve_exact(data_section_len)
            .map_err(|_| GeoDataError::AllocationFailed {
                bytes: data_section_len,
            })?;
        data.resize(data_section_len, 0);
        source.read_exact_at(pointer_base, &mut data)?;
        Some(data)
    } else {
        None
    };

    let layout = MmdbLayout {
        format,
        ipv6: meta.ip_version == 6,
        node_count,
        record_size: meta.record_size,
        node_byte_size,
        tree_bytes,
        pointer_base,
        data_section_len,
        file_len,
    };
    Ok((layout, data_section))
}

enum DecodedRecord {
    InvalidSchema,
    None,
    One(usize),
    Many(Vec<usize>),
}

/// Fixed-capacity direct-mapped cache for decoded data-section records.
/// Bounds peak temporary RAM regardless of data-section cardinality.
struct DecodedCache {
    slots: Vec<Option<(usize, DecodedRecord)>>,
}

impl DecodedCache {
    fn new() -> Result<Self, GeoDataError> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(DECODED_CACHE_SLOTS).map_err(|_| {
            GeoDataError::AllocationFailed {
                bytes: DECODED_CACHE_SLOTS * std::mem::size_of::<Option<(usize, DecodedRecord)>>(),
            }
        })?;
        slots.resize_with(DECODED_CACHE_SLOTS, || None);
        Ok(Self { slots })
    }

    fn slot_index(offset: usize) -> usize {
        // Golden-ratio multiplicative mixing maps nearby byte offsets cleanly.
        let mixed = offset.wrapping_mul(0x9e37_79b9_usize);
        (mixed ^ (mixed >> 12)) & (DECODED_CACHE_SLOTS - 1)
    }

    fn get_or_decode<F>(&mut self, offset: usize, decode: F) -> &DecodedRecord
    where
        F: FnOnce() -> DecodedRecord,
    {
        let idx = Self::slot_index(offset);
        if matches!(self.slots[idx], Some((key, _)) if key == offset) {
            return &self.slots[idx].as_ref().expect("matched slot").1;
        }
        let value = decode();
        self.slots[idx] = Some((offset, value));
        &self.slots[idx].as_ref().expect("inserted slot").1
    }
}

type ProjectedMmdb = (Vec<IpCategory>, Vec<V4Alias>, usize);

/// Single-pass streaming DFS over the MMDB search tree.
///
/// When `verify` is true, validates every reachable tree edge, cycle bound,
/// data pointer, and referenced data-section value graph (matching
/// `maxminddb::Reader::verify`). When `categories` is `Some`, simultaneously
/// projects matching networks for all three country schemas into compact CIDRs.
fn walk_tree<S: MmdbSource>(
    source: &mut S,
    layout: MmdbLayout,
    data_section: &[u8],
    verify: bool,
    mut categories: Option<&mut Vec<IpCategory>>,
) -> Result<Option<ProjectedMmdb>, GeoDataError> {
    let mut ledger = AllocationLedger::default();
    if let Some(cats) = categories.as_deref() {
        let initial = cats
            .capacity()
            .saturating_mul(std::mem::size_of::<IpCategory>());
        ledger.reserve(initial)?;
    }
    let mut projecting = categories.is_some() && ledger.used < layout.file_len;
    if !verify && !projecting {
        return Ok(None);
    }

    let bit_count: u8 = if layout.ipv6 { 128 } else { 32 };
    let (has_ipv4_subtree, ipv4_start) = if layout.ipv6 {
        find_ipv4_start(source, layout)?
    } else {
        (false, 0)
    };

    let mut verify_state = if verify {
        Some(VerifyState::new(data_section.len())?)
    } else {
        None
    };
    let mut decoded_cache = if projecting {
        Some(DecodedCache::new()?)
    } else {
        None
    };
    let mut v4_aliases: Vec<V4Alias> = Vec::new();
    if projecting && has_ipv4_subtree {
        // ::/96 maps directly into category.v4 without duplicating V4 CIDRs as V6.
        if ensure_vec_capacity(&mut v4_aliases, 1, &mut ledger).is_ok() {
            v4_aliases.push(V4Alias { prefix: 0, len: 96 });
        } else {
            projecting = false;
            if !verify {
                return Ok(None);
            }
        }
    }

    let max_iterations = layout.node_count.saturating_mul(3);
    let mut leaf_iterations: usize = 0;
    let mut projected_leaves: usize = 0;

    let mut stack: Vec<(usize, u128, u8)> = Vec::with_capacity(130);
    stack.push((0, 0, 0));

    while let Some((node, ip, prefix)) = stack.pop() {
        if !verify && !projecting {
            return Ok(None);
        }
        // Match maxminddb's Within alias check: only treat ipv4_start as an
        // alias outside ::/96 (ip > u32::MAX), never inside the IPv4 subtree
        // itself so cycles returning to ipv4_start on right branches are caught.
        if has_ipv4_subtree && ipv4_start != 0 && node == ipv4_start && ip > u128::from(u32::MAX) {
            if projecting {
                if prefix <= 96 {
                    if ensure_vec_capacity(&mut v4_aliases, 1, &mut ledger).is_ok() {
                        v4_aliases.push(V4Alias {
                            prefix: ip,
                            len: prefix,
                        });
                    } else {
                        projecting = false;
                    }
                } else {
                    projecting = false;
                }
            }
            continue;
        }

        if node < layout.node_count {
            if prefix >= bit_count {
                return Err(invalid("country MMDB search tree cycle or invalid depth"));
            }
            let (left, right) = source.read_node(layout, node)?;
            let right_ip = ip | (1_u128 << (bit_count - 1 - prefix));
            stack.push((right, right_ip, prefix + 1));
            stack.push((left, ip, prefix + 1));
        } else if node == layout.node_count {
            leaf_iterations += 1;
            if leaf_iterations > max_iterations {
                return Err(invalid("country MMDB search tree exceeded iteration bound"));
            }
        } else {
            leaf_iterations += 1;
            if leaf_iterations > max_iterations {
                return Err(invalid("country MMDB search tree exceeded iteration bound"));
            }
            let data_offset = node
                .checked_sub(layout.node_count + DATA_SECTION_SEPARATOR_SIZE)
                .ok_or_else(|| invalid("country MMDB invalid data section pointer"))?;
            if data_offset >= data_section.len() {
                return Err(invalid(
                    "country MMDB data pointer extends beyond data section",
                ));
            }
            if let Some(state) = verify_state.as_mut() {
                verify_value_at(data_section, data_offset, state)?;
            }

            if projecting {
                projected_leaves += 1;
                if projected_leaves >= layout.file_len {
                    projecting = false;
                    continue;
                }
                let cats = categories
                    .as_deref_mut()
                    .expect("projecting implies categories");
                let decoded = decoded_cache
                    .as_mut()
                    .expect("projecting implies decoded cache")
                    .get_or_decode(data_offset, || {
                        decode_record_matches(data_section, data_offset, layout.format, cats)
                    });
                match decoded {
                    DecodedRecord::InvalidSchema => {
                        projecting = false;
                    }
                    DecodedRecord::None => {}
                    DecodedRecord::One(at) => {
                        if !push_projected_network(
                            &mut cats[*at],
                            layout.ipv6,
                            has_ipv4_subtree,
                            ip,
                            prefix,
                            &mut ledger,
                        )? {
                            projecting = false;
                        }
                    }
                    DecodedRecord::Many(indices) => {
                        for &at in indices.iter() {
                            if !push_projected_network(
                                &mut cats[at],
                                layout.ipv6,
                                has_ipv4_subtree,
                                ip,
                                prefix,
                                &mut ledger,
                            )? {
                                projecting = false;
                                break;
                            }
                        }
                    }
                }
                if projecting && ledger.used >= layout.file_len {
                    compact_projection(cats, &mut ledger)?;
                    if ledger.used >= layout.file_len {
                        projecting = false;
                    }
                }
            }
        }
    }

    if !projecting {
        return Ok(None);
    }
    let Some(cats) = categories else {
        return Ok(None);
    };

    compact_projection(cats, &mut ledger)?;
    compact_vec(cats, &mut ledger)?;
    compact_vec(&mut v4_aliases, &mut ledger)?;
    if ledger.used < layout.file_len {
        Ok(Some((std::mem::take(cats), v4_aliases, ledger.used)))
    } else {
        Ok(None)
    }
}

fn find_ipv4_start<S: MmdbSource>(
    source: &mut S,
    layout: MmdbLayout,
) -> Result<(bool, usize), GeoDataError> {
    let mut node = 0;
    for _ in 0..96 {
        if node >= layout.node_count {
            return Ok((false, node));
        }
        let (left, _) = source.read_node(layout, node)?;
        node = left;
    }
    Ok((node < layout.node_count, node))
}

fn push_projected_network(
    category: &mut IpCategory,
    ipv6: bool,
    has_ipv4_subtree: bool,
    ip: u128,
    prefix: u8,
    ledger: &mut AllocationLedger,
) -> Result<bool, GeoDataError> {
    let reserve_v4 =
        |cat: &mut IpCategory, ledger: &mut AllocationLedger| -> Result<bool, GeoDataError> {
            match ensure_vec_capacity(&mut cat.v4, 1, ledger) {
                Ok(()) => Ok(true),
                Err(GeoDataError::AllocationFailed { .. }) => Ok(false),
                Err(err) => Err(err),
            }
        };
    let reserve_v6 =
        |cat: &mut IpCategory, ledger: &mut AllocationLedger| -> Result<bool, GeoDataError> {
            match ensure_vec_capacity(&mut cat.v6, 1, ledger) {
                Ok(()) => Ok(true),
                Err(GeoDataError::AllocationFailed { .. }) => Ok(false),
                Err(err) => Err(err),
            }
        };

    if !ipv6 {
        if !reserve_v4(category, ledger)? {
            return Ok(false);
        }
        category.v4.push(Cidr4 {
            network: (ip as u32).to_be_bytes(),
            prefix,
        });
    } else if has_ipv4_subtree && ip <= u128::from(u32::MAX) && prefix >= 96 {
        // Inside ::/96 IPv4 subtree: stored once in category.v4; ::/96 and any
        // IPv4-mapped/6to4/Teredo aliases resolve through v4_aliases on lookup.
        if !reserve_v4(category, ledger)? {
            return Ok(false);
        }
        category.v4.push(Cidr4 {
            network: (ip as u32).to_be_bytes(),
            prefix: prefix - 96,
        });
    } else {
        if !reserve_v6(category, ledger)? {
            return Ok(false);
        }
        category.v6.push(Cidr6 {
            network: ip.to_be_bytes(),
            prefix,
        });
        if ip == 0 && prefix <= 96 {
            // Data leaf at or above ::/96 answers every V4 lookup as well.
            if !reserve_v4(category, ledger)? {
                return Ok(false);
            }
            category.v4.push(Cidr4 {
                network: [0; 4],
                prefix: 0,
            });
        }
    }
    Ok(true)
}

fn compact_projection(
    categories: &mut [IpCategory],
    ledger: &mut AllocationLedger,
) -> Result<(), GeoDataError> {
    for category in categories {
        compact_v4(&mut category.v4);
        compact_v6(&mut category.v6);
        compact_vec(&mut category.v4, ledger)?;
        compact_vec(&mut category.v6, ledger)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Self-contained MMDB 2.0 wire verifier & typed schema decoder
// ---------------------------------------------------------------------------

struct VerifyState {
    // 1 bit per byte offset in the section (<= 256 KiB for <= 2 MiB data section).
    validated: Vec<u64>,
    // Pointer recursion stack bounded by MAX_SKIP_DEPTH + 1 (~1 KiB).
    active: Vec<usize>,
    work_remaining: usize,
}

impl VerifyState {
    fn new(section_len: usize) -> Result<Self, GeoDataError> {
        let words = section_len.div_ceil(64);
        let mut validated = Vec::new();
        validated
            .try_reserve_exact(words)
            .map_err(|_| GeoDataError::AllocationFailed {
                bytes: words.saturating_mul(std::mem::size_of::<u64>()),
            })?;
        validated.resize(words, 0);
        let active_cap = usize::from(MAX_SKIP_DEPTH) + 2;
        let mut active = Vec::new();
        active
            .try_reserve_exact(active_cap)
            .map_err(|_| GeoDataError::AllocationFailed {
                bytes: active_cap.saturating_mul(std::mem::size_of::<usize>()),
            })?;
        Ok(Self {
            validated,
            active,
            work_remaining: section_len.saturating_mul(8),
        })
    }

    fn is_validated(&self, offset: usize) -> bool {
        self.validated
            .get(offset / 64)
            .is_some_and(|word| (word & (1_u64 << (offset % 64))) != 0)
    }

    fn mark_validated(&mut self, offset: usize) {
        if let Some(word) = self.validated.get_mut(offset / 64) {
            *word |= 1_u64 << (offset % 64);
        }
    }

    fn push_active(&mut self, offset: usize) -> bool {
        if self.active.contains(&offset) {
            return false;
        }
        self.active.push(offset);
        true
    }

    fn pop_active(&mut self) {
        let _ = self.active.pop();
    }

    fn charge(&mut self, amount: usize) -> Result<(), GeoDataError> {
        self.work_remaining = self
            .work_remaining
            .checked_sub(amount)
            .ok_or_else(|| invalid("country MMDB exceeded maximum verification work"))?;
        Ok(())
    }
}

struct WireCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    fn new(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }

    fn eat_byte(&mut self) -> Result<u8, GeoDataError> {
        let byte = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| invalid("country MMDB unexpected end of data"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn take_bytes(&mut self, len: usize) -> Result<&'a [u8], GeoDataError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.buf.len())
            .ok_or_else(|| invalid("country MMDB value extends beyond buffer"))?;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn size_and_type(&mut self) -> Result<(usize, usize), GeoDataError> {
        let ctrl = self.eat_byte()?;
        let mut type_num = usize::from(ctrl >> 5);
        if type_num == TYPE_EXTENDED {
            type_num = usize::from(self.eat_byte()?) + TYPE_MAP;
        }
        let raw_size = usize::from(ctrl & 0x1f);
        let size = if raw_size < 29 || type_num == TYPE_POINTER {
            raw_size
        } else {
            match raw_size {
                29 => 29 + usize::from(self.eat_byte()?),
                30 => {
                    let b = self.take_bytes(2)?;
                    285 + (usize::from(b[0]) << 8) + usize::from(b[1])
                }
                _ => {
                    let b = self.take_bytes(3)?;
                    65_821
                        + (usize::from(b[0]) << 16)
                        + (usize::from(b[1]) << 8)
                        + usize::from(b[2])
                }
            }
        };
        Ok((size, type_num))
    }

    fn decode_pointer(&mut self, size: usize) -> Result<usize, GeoDataError> {
        let pointer_size = ((size >> 3) & 0x3) + 1;
        let b = self.take_bytes(pointer_size)?;
        let target = match pointer_size {
            1 => ((size & 0x7) << 8) | usize::from(b[0]),
            2 => (((size & 0x7) << 16) | (usize::from(b[0]) << 8) | usize::from(b[1])) + 2048,
            3 => {
                (((size & 0x7) << 24)
                    | (usize::from(b[0]) << 16)
                    | (usize::from(b[1]) << 8)
                    | usize::from(b[2]))
                    + 526_336
            }
            _ => {
                (usize::from(b[0]) << 24)
                    | (usize::from(b[1]) << 16)
                    | (usize::from(b[2]) << 8)
                    | usize::from(b[3])
            }
        };
        Ok(target)
    }

    fn skip_value(&mut self, depth: u16) -> Result<(), GeoDataError> {
        let (size, type_num) = self.size_and_type()?;
        match type_num {
            TYPE_POINTER => {
                let _ = self.decode_pointer(size)?;
                Ok(())
            }
            TYPE_STRING | TYPE_BYTES => {
                let _ = self.take_bytes(size)?;
                Ok(())
            }
            TYPE_DOUBLE => {
                if size != 8 {
                    return Err(invalid("invalid MMDB double size"));
                }
                let _ = self.take_bytes(8)?;
                Ok(())
            }
            TYPE_FLOAT => {
                if size != 4 {
                    return Err(invalid("invalid MMDB float size"));
                }
                let _ = self.take_bytes(4)?;
                Ok(())
            }
            TYPE_UINT16 => skip_uint(self, size, 2),
            TYPE_UINT32 | TYPE_INT32 => skip_uint(self, size, 4),
            TYPE_UINT64 => skip_uint(self, size, 8),
            TYPE_UINT128 => skip_uint(self, size, 16),
            TYPE_BOOL => {
                if size > 1 {
                    return Err(invalid("invalid MMDB bool value"));
                }
                Ok(())
            }
            TYPE_MAP => {
                let next = next_depth(depth)?;
                for _ in 0..size {
                    self.skip_value(next)?;
                    self.skip_value(next)?;
                }
                Ok(())
            }
            TYPE_ARRAY => {
                let next = next_depth(depth)?;
                for _ in 0..size {
                    self.skip_value(next)?;
                }
                Ok(())
            }
            _ => Err(invalid("unknown MMDB data type")),
        }
    }

    /// Reads the next string value (dereferencing pointers up to `MAX_SKIP_DEPTH`).
    /// Returns `Ok(None)` if the resolved value is NOT a UTF-8 string.
    fn read_str_value(&mut self, depth: u16) -> Result<Option<&'a str>, GeoDataError> {
        let (size, type_num) = self.size_and_type()?;
        match type_num {
            TYPE_STRING => {
                let bytes = self.take_bytes(size)?;
                std::str::from_utf8(bytes)
                    .map(Some)
                    .map_err(|_| invalid("invalid UTF-8 in MMDB string"))
            }
            TYPE_POINTER => {
                let target = self.decode_pointer(size)?;
                let next = next_depth(depth)?;
                let mut sub = WireCursor::new(self.buf, target);
                sub.read_str_value(next)
            }
            _ => Ok(None),
        }
    }

    fn read_exact_uint(
        &mut self,
        expected_type: usize,
        depth: u16,
    ) -> Result<Option<u64>, GeoDataError> {
        let (size, type_num) = self.size_and_type()?;
        match type_num {
            t if t == expected_type => {
                let max_bytes = match expected_type {
                    TYPE_UINT16 => 2,
                    TYPE_UINT32 => 4,
                    TYPE_UINT64 => 8,
                    _ => return Ok(None),
                };
                if size <= max_bytes {
                    Ok(Some(read_be_u64(self.take_bytes(size)?)))
                } else {
                    Ok(None)
                }
            }
            TYPE_POINTER => {
                let target = self.decode_pointer(size)?;
                let next = next_depth(depth)?;
                let mut sub = WireCursor::new(self.buf, target);
                sub.read_exact_uint(expected_type, next)
            }
            _ => Ok(None),
        }
    }
}

fn read_be_u64(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0_u64, |acc, &b| (acc << 8) | u64::from(b))
}

fn skip_uint(cursor: &mut WireCursor<'_>, size: usize, max: usize) -> Result<(), GeoDataError> {
    if size > max {
        return Err(invalid("invalid MMDB integer size"));
    }
    let _ = cursor.take_bytes(size)?;
    Ok(())
}

fn next_depth(depth: u16) -> Result<u16, GeoDataError> {
    if depth >= MAX_SKIP_DEPTH {
        return Err(invalid(
            "country MMDB exceeded maximum data structure depth",
        ));
    }
    Ok(depth + 1)
}

fn verify_value_at(buf: &[u8], offset: usize, state: &mut VerifyState) -> Result<(), GeoDataError> {
    if state.is_validated(offset) {
        return Ok(());
    }
    if !state.push_active(offset) {
        return Err(invalid("cyclic data pointer in country MMDB"));
    }
    let mut cursor = WireCursor::new(buf, offset);
    let result = verify_cursor_value(&mut cursor, 0, state);
    state.pop_active();
    if result.is_ok() {
        state.mark_validated(offset);
    }
    result
}

fn verify_cursor_value(
    cursor: &mut WireCursor<'_>,
    depth: u16,
    state: &mut VerifyState,
) -> Result<(), GeoDataError> {
    let (size, type_num) = cursor.size_and_type()?;
    state.charge(1)?;
    match type_num {
        TYPE_STRING => {
            state.charge(size)?;
            let bytes = cursor.take_bytes(size)?;
            std::str::from_utf8(bytes)
                .map(|_| ())
                .map_err(|_| invalid("invalid UTF-8 in country MMDB string"))
        }
        TYPE_POINTER => {
            let target = cursor.decode_pointer(size)?;
            if target >= cursor.buf.len() {
                return Err(invalid("country MMDB pointer target out of bounds"));
            }
            if state.is_validated(target) {
                return Ok(());
            }
            let next = next_depth(depth)?;
            if !state.push_active(target) {
                return Err(invalid("cyclic data pointer in country MMDB"));
            }
            let mut sub = WireCursor::new(cursor.buf, target);
            let result = verify_cursor_value(&mut sub, next, state);
            state.pop_active();
            if result.is_ok() {
                state.mark_validated(target);
            }
            result
        }
        TYPE_MAP => {
            let next = next_depth(depth)?;
            for _ in 0..size {
                verify_cursor_value(cursor, next, state)?;
                verify_cursor_value(cursor, next, state)?;
            }
            Ok(())
        }
        TYPE_ARRAY => {
            let next = next_depth(depth)?;
            for _ in 0..size {
                verify_cursor_value(cursor, next, state)?;
            }
            Ok(())
        }
        TYPE_BYTES => {
            let _ = cursor.take_bytes(size)?;
            Ok(())
        }
        TYPE_DOUBLE => {
            if size != 8 {
                return Err(invalid("invalid MMDB double size"));
            }
            let _ = cursor.take_bytes(8)?;
            Ok(())
        }
        TYPE_FLOAT => {
            if size != 4 {
                return Err(invalid("invalid MMDB float size"));
            }
            let _ = cursor.take_bytes(4)?;
            Ok(())
        }
        TYPE_UINT16 => skip_uint(cursor, size, 2),
        TYPE_UINT32 | TYPE_INT32 => skip_uint(cursor, size, 4),
        TYPE_UINT64 => skip_uint(cursor, size, 8),
        TYPE_UINT128 => skip_uint(cursor, size, 16),
        TYPE_BOOL => {
            if size > 1 {
                return Err(invalid("invalid MMDB bool value"));
            }
            Ok(())
        }
        _ => Err(invalid("unknown MMDB data type")),
    }
}

struct ParsedMetadata {
    binary_format_major_version: u16,
    build_epoch: u64,
    database_type: String,
    description_empty: bool,
    ip_version: u16,
    node_count: u32,
    record_size: u16,
}

fn parse_metadata(buf: &[u8]) -> Result<ParsedMetadata, GeoDataError> {
    let mut cursor = WireCursor::new(buf, 0);
    let (map_len, type_num) = resolve_container(&mut cursor, 0)?;
    if type_num != TYPE_MAP {
        return Err(invalid("country MMDB metadata must be a map"));
    }

    let mut major = None;
    let mut minor = None;
    let mut build_epoch = None;
    let mut database_type = None;
    let mut description_empty = None;
    let mut ip_version = None;
    let mut languages_seen = false;
    let mut node_count = None;
    let mut record_size = None;

    for _ in 0..map_len {
        let key = cursor
            .read_str_value(0)?
            .ok_or_else(|| invalid("country MMDB metadata key must be a string"))?;
        match key {
            "binary_format_major_version" => {
                if major.is_some() {
                    return Err(invalid("duplicate binary_format_major_version"));
                }
                let v = cursor
                    .read_exact_uint(TYPE_UINT16, 0)?
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| invalid("invalid binary_format_major_version"))?;
                major = Some(v);
            }
            "binary_format_minor_version" => {
                if minor.is_some() {
                    return Err(invalid("duplicate binary_format_minor_version"));
                }
                let v = cursor
                    .read_exact_uint(TYPE_UINT16, 0)?
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| invalid("invalid binary_format_minor_version"))?;
                minor = Some(v);
            }
            "build_epoch" => {
                if build_epoch.is_some() {
                    return Err(invalid("duplicate build_epoch"));
                }
                let v = cursor
                    .read_exact_uint(TYPE_UINT64, 0)?
                    .ok_or_else(|| invalid("invalid build_epoch"))?;
                build_epoch = Some(v);
            }
            "database_type" => {
                if database_type.is_some() {
                    return Err(invalid("duplicate database_type"));
                }
                let s = cursor
                    .read_str_value(0)?
                    .ok_or_else(|| invalid("invalid database_type"))?;
                database_type = Some(s.to_owned());
            }
            "description" => {
                if description_empty.is_some() {
                    return Err(invalid("duplicate description"));
                }
                description_empty = Some(parse_description_is_empty(&mut cursor, 0)?);
            }
            "ip_version" => {
                if ip_version.is_some() {
                    return Err(invalid("duplicate ip_version"));
                }
                let v = cursor
                    .read_exact_uint(TYPE_UINT16, 0)?
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| invalid("invalid ip_version"))?;
                ip_version = Some(v);
            }
            "languages" => {
                if languages_seen {
                    return Err(invalid("duplicate languages"));
                }
                parse_languages_array(&mut cursor, 0)?;
                languages_seen = true;
            }
            "node_count" => {
                if node_count.is_some() {
                    return Err(invalid("duplicate node_count"));
                }
                let v = cursor
                    .read_exact_uint(TYPE_UINT32, 0)?
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| invalid("invalid node_count"))?;
                node_count = Some(v);
            }
            "record_size" => {
                if record_size.is_some() {
                    return Err(invalid("duplicate record_size"));
                }
                let v = cursor
                    .read_exact_uint(TYPE_UINT16, 0)?
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| invalid("invalid record_size"))?;
                record_size = Some(v);
            }
            _ => {
                cursor.skip_value(0)?;
            }
        }
    }

    let _ = minor.ok_or_else(|| invalid("missing binary_format_minor_version"))?;
    if !languages_seen {
        return Err(invalid("missing languages in country MMDB metadata"));
    }
    Ok(ParsedMetadata {
        binary_format_major_version: major
            .ok_or_else(|| invalid("missing binary_format_major_version"))?,
        build_epoch: build_epoch.ok_or_else(|| invalid("missing build_epoch"))?,
        database_type: database_type.ok_or_else(|| invalid("missing database_type"))?,
        description_empty: description_empty.ok_or_else(|| invalid("missing description"))?,
        ip_version: ip_version.ok_or_else(|| invalid("missing ip_version"))?,
        node_count: node_count.ok_or_else(|| invalid("missing node_count"))?,
        record_size: record_size.ok_or_else(|| invalid("missing record_size"))?,
    })
}

fn resolve_container<'a>(
    cursor: &mut WireCursor<'a>,
    depth: u16,
) -> Result<(usize, usize), GeoDataError> {
    let (size, type_num) = cursor.size_and_type()?;
    if type_num == TYPE_POINTER {
        let target = cursor.decode_pointer(size)?;
        let next = next_depth(depth)?;
        cursor.pos = target;
        resolve_container(cursor, next)
    } else {
        Ok((size, type_num))
    }
}

fn parse_description_is_empty(
    cursor: &mut WireCursor<'_>,
    depth: u16,
) -> Result<bool, GeoDataError> {
    let (size, type_num) = cursor.size_and_type()?;
    if type_num == TYPE_POINTER {
        let target = cursor.decode_pointer(size)?;
        let next = next_depth(depth)?;
        let mut sub = WireCursor::new(cursor.buf, target);
        return parse_description_is_empty(&mut sub, next);
    }
    if type_num != TYPE_MAP {
        return Err(invalid("invalid description map"));
    }
    let next = next_depth(depth)?;
    for _ in 0..size {
        let _ = cursor
            .read_str_value(next)?
            .ok_or_else(|| invalid("invalid description key"))?;
        let _ = cursor
            .read_str_value(next)?
            .ok_or_else(|| invalid("invalid description value"))?;
    }
    Ok(size == 0)
}

fn parse_languages_array(cursor: &mut WireCursor<'_>, depth: u16) -> Result<(), GeoDataError> {
    let (size, type_num) = cursor.size_and_type()?;
    if type_num == TYPE_POINTER {
        let target = cursor.decode_pointer(size)?;
        let next = next_depth(depth)?;
        let mut sub = WireCursor::new(cursor.buf, target);
        return parse_languages_array(&mut sub, next);
    }
    if type_num != TYPE_ARRAY {
        return Err(invalid("invalid languages array"));
    }
    let next = next_depth(depth)?;
    for _ in 0..size {
        let _ = cursor
            .read_str_value(next)?
            .ok_or_else(|| invalid("invalid language entry"))?;
    }
    Ok(())
}

fn decode_record_matches(
    data: &[u8],
    offset: usize,
    format: Format,
    categories: &[IpCategory],
) -> DecodedRecord {
    match format {
        Format::Sing => {
            let mut cursor = WireCursor::new(data, offset);
            let Ok(Some(value)) = cursor.read_str_value(0) else {
                return DecodedRecord::InvalidSchema;
            };
            match_single_code(categories, value, false)
        }
        Format::Meta => decode_meta_record(data, offset, categories, 0),
        Format::MaxMind => decode_maxmind_record(data, offset, categories, 0),
    }
}

fn match_single_code(
    categories: &[IpCategory],
    value: &str,
    case_insensitive: bool,
) -> DecodedRecord {
    let found = if case_insensitive {
        categories.binary_search_by(|cat| {
            cat.code
                .as_str()
                .bytes()
                .cmp(value.bytes().map(|b| b.to_ascii_lowercase()))
        })
    } else {
        categories.binary_search_by(|cat| cat.code.as_str().cmp(value))
    };
    match found {
        Ok(idx) => DecodedRecord::One(idx),
        Err(_) => DecodedRecord::None,
    }
}

fn decode_meta_record(
    data: &[u8],
    offset: usize,
    categories: &[IpCategory],
    depth: u16,
) -> DecodedRecord {
    let mut cursor = WireCursor::new(data, offset);
    let Ok((size, type_num)) = cursor.size_and_type() else {
        return DecodedRecord::InvalidSchema;
    };
    match type_num {
        TYPE_POINTER => {
            let Ok(target) = cursor.decode_pointer(size) else {
                return DecodedRecord::InvalidSchema;
            };
            let Ok(next) = next_depth(depth) else {
                return DecodedRecord::InvalidSchema;
            };
            decode_meta_record(data, target, categories, next)
        }
        TYPE_STRING => {
            let Ok(bytes) = cursor.take_bytes(size) else {
                return DecodedRecord::InvalidSchema;
            };
            let Ok(value) = std::str::from_utf8(bytes) else {
                return DecodedRecord::InvalidSchema;
            };
            match_single_code(categories, value, false)
        }
        TYPE_ARRAY => {
            let Ok(next) = next_depth(depth) else {
                return DecodedRecord::InvalidSchema;
            };
            let mut first: Option<usize> = None;
            let mut many: Vec<usize> = Vec::new();
            for _ in 0..size {
                let Ok(Some(value)) = cursor.read_str_value(next) else {
                    return DecodedRecord::InvalidSchema;
                };
                if let Ok(idx) = categories.binary_search_by(|cat| cat.code.as_str().cmp(value)) {
                    match first {
                        None => first = Some(idx),
                        Some(prev) if prev == idx => {}
                        Some(prev) => {
                            if many.is_empty() {
                                if many.try_reserve(2).is_err() {
                                    return DecodedRecord::InvalidSchema;
                                }
                                many.push(prev);
                            }
                            if !many.contains(&idx) {
                                if many.try_reserve(1).is_err() {
                                    return DecodedRecord::InvalidSchema;
                                }
                                many.push(idx);
                            }
                        }
                    }
                }
            }
            if !many.is_empty() {
                DecodedRecord::Many(many)
            } else if let Some(idx) = first {
                DecodedRecord::One(idx)
            } else {
                DecodedRecord::None
            }
        }
        _ => DecodedRecord::InvalidSchema,
    }
}

fn decode_maxmind_record(
    data: &[u8],
    offset: usize,
    categories: &[IpCategory],
    depth: u16,
) -> DecodedRecord {
    let mut cursor = WireCursor::new(data, offset);
    let Ok((map_len, type_num)) = resolve_container(&mut cursor, depth) else {
        return DecodedRecord::InvalidSchema;
    };
    if type_num != TYPE_MAP {
        return DecodedRecord::InvalidSchema;
    }
    let Ok(next) = next_depth(depth) else {
        return DecodedRecord::InvalidSchema;
    };
    for _ in 0..map_len {
        let Ok(Some(key)) = cursor.read_str_value(next) else {
            return DecodedRecord::InvalidSchema;
        };
        if key == "country" {
            return decode_maxmind_country_map(&mut cursor, categories, next);
        }
        if cursor.skip_value(next).is_err() {
            return DecodedRecord::InvalidSchema;
        }
    }
    DecodedRecord::None
}

fn decode_maxmind_country_map(
    cursor: &mut WireCursor<'_>,
    categories: &[IpCategory],
    depth: u16,
) -> DecodedRecord {
    let Ok((size, type_num)) = cursor.size_and_type() else {
        return DecodedRecord::InvalidSchema;
    };
    if type_num == TYPE_POINTER {
        let Ok(target) = cursor.decode_pointer(size) else {
            return DecodedRecord::InvalidSchema;
        };
        let Ok(next) = next_depth(depth) else {
            return DecodedRecord::InvalidSchema;
        };
        let mut sub = WireCursor::new(cursor.buf, target);
        return decode_maxmind_country_map(&mut sub, categories, next);
    }
    if type_num != TYPE_MAP {
        return DecodedRecord::InvalidSchema;
    }
    let Ok(next) = next_depth(depth) else {
        return DecodedRecord::InvalidSchema;
    };
    for _ in 0..size {
        let Ok(Some(key)) = cursor.read_str_value(next) else {
            return DecodedRecord::InvalidSchema;
        };
        if key == "iso_code" {
            let Ok(Some(iso)) = cursor.read_str_value(next) else {
                return DecodedRecord::InvalidSchema;
            };
            return match_single_code(categories, iso, true);
        }
        if cursor.skip_value(next).is_err() {
            return DecodedRecord::InvalidSchema;
        }
    }
    DecodedRecord::None
}

fn invalid(detail: &str) -> GeoDataError {
    GeoDataError::InvalidCountry(detail.into())
}

fn canonical_code_matches(value: &str, selector: &str) -> bool {
    value
        .bytes()
        .eq(selector.bytes().map(|byte| byte.to_ascii_lowercase()))
}
