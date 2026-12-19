//! Bounded, forward-compatible localized metadata (`i18n`) for YAML documents.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};

pub(crate) const MAX_I18N_LOCALES: usize = 32;
pub(crate) const MAX_I18N_NAME_BYTES: usize = 256;
pub(crate) const MAX_I18N_DESCRIPTION_BYTES: usize = 2048;

pub(crate) type LocalizedMap = BTreeMap<String, LocalizedEntry>;

#[cfg(any(feature = "inbound-http", test))]
pub(crate) type LocalizedParamMap = BTreeMap<String, LocalizedParamEntry>;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct LocalizedEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

#[cfg(any(feature = "inbound-http", test))]
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct LocalizedParamEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

pub(crate) fn valid_locale_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 35 {
        return false;
    }
    let mut segments = tag.split('-');
    let Some(primary) = segments.next() else {
        return false;
    };
    if !(2..=8).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    segments.all(|segment| {
        (1..=8).contains(&segment.len()) && segment.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

pub(crate) fn valid_display_name(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && value.len() <= MAX_I18N_NAME_BYTES
        && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn valid_description(value: &str) -> bool {
    value.len() <= MAX_I18N_DESCRIPTION_BYTES && !value.as_bytes().contains(&0)
}

fn invalid_i18n(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn validate_localized_map(map: &LocalizedMap) -> io::Result<()> {
    if map.len() > MAX_I18N_LOCALES {
        return Err(invalid_i18n("i18n exceeds locale limit"));
    }
    for (locale, entry) in map {
        if !valid_locale_tag(locale) {
            return Err(invalid_i18n("invalid i18n locale tag"));
        }
        if let Some(name) = &entry.name
            && !valid_display_name(name)
        {
            return Err(invalid_i18n("invalid i18n name"));
        }
        if let Some(description) = &entry.description
            && !valid_description(description)
        {
            return Err(invalid_i18n("invalid i18n description"));
        }
    }
    Ok(())
}

#[cfg(any(feature = "inbound-http", test))]
pub(crate) fn validate_localized_param_map(map: &LocalizedParamMap) -> io::Result<()> {
    if map.len() > MAX_I18N_LOCALES {
        return Err(invalid_i18n("parameter i18n exceeds locale limit"));
    }
    for (locale, entry) in map {
        if !valid_locale_tag(locale) {
            return Err(invalid_i18n("invalid parameter i18n locale tag"));
        }
        if let Some(label) = &entry.label
            && !valid_display_name(label)
        {
            return Err(invalid_i18n("invalid parameter i18n label"));
        }
        if let Some(description) = &entry.description
            && !valid_description(description)
        {
            return Err(invalid_i18n("invalid parameter i18n description"));
        }
    }
    Ok(())
}

#[cfg(feature = "invoke")]
pub(crate) fn validate_localized_yaml_value(value: serde_yaml_ng::Value) -> io::Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let map: LocalizedMap = serde_yaml_ng::from_value(value)
        .map_err(|_| invalid_i18n("i18n must be a locale mapping"))?;
    validate_localized_map(&map)
}
