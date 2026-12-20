//! Bounded, forward-compatible localized metadata for YAML documents.
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error as _, MapAccess, Visitor},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
};

const MAX_I18N_LOCALES: usize = 32;
const MAX_I18N_NAME_BYTES: usize = 256;
const MAX_I18N_DESCRIPTION_BYTES: usize = 2048;

pub(crate) type LocalizedMap = BTreeMap<String, LocalizedEntry>;
pub(crate) type LocalizedParamMap = BTreeMap<String, LocalizedParamEntry>;

#[derive(Deserialize, Serialize)]
pub(crate) struct LocalizedEntry {
    #[serde(
        default,
        deserialize_with = "display_name",
        skip_serializing_if = "Option::is_none"
    )]
    name: Option<String>,
    #[serde(
        default,
        deserialize_with = "description",
        skip_serializing_if = "Option::is_none"
    )]
    description: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct LocalizedParamEntry {
    #[serde(
        default,
        deserialize_with = "display_name",
        skip_serializing_if = "Option::is_none"
    )]
    label: Option<String>,
    #[serde(
        default,
        deserialize_with = "description",
        skip_serializing_if = "Option::is_none"
    )]
    description: Option<String>,
}

fn display_name<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let value = String::deserialize(d)?;
    if value.trim().is_empty()
        || value.len() > MAX_I18N_NAME_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(D::Error::custom("invalid i18n name or label"));
    }
    Ok(Some(value))
}

pub(crate) fn valid_description(value: &str) -> bool {
    value.len() <= MAX_I18N_DESCRIPTION_BYTES && !value.as_bytes().contains(&0)
}

fn description<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let value = String::deserialize(d)?;
    if !valid_description(&value) {
        return Err(D::Error::custom("invalid i18n description"));
    }
    Ok(Some(value))
}

// YAML's map and struct deserializers treat null as an empty map. Use
// deserialize_any for the map itself and require a present value per locale.
pub(crate) fn localized_map<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<BTreeMap<String, T>, D::Error> {
    struct Locales<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Locales<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an i18n locale mapping")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            let mut seen = BTreeSet::new();
            while let Some(tag) = entries.next_key::<String>()? {
                if result.len() >= MAX_I18N_LOCALES
                    || tag.len() > 35
                    || oxilangtag::LanguageTag::parse(tag.as_str()).is_err()
                {
                    return Err(A::Error::custom("invalid or excessive i18n locale"));
                }
                if !seen.insert(tag.to_ascii_lowercase()) {
                    return Err(A::Error::custom("duplicate i18n locale"));
                }
                let entry = entries
                    .next_value::<Option<T>>()?
                    .ok_or_else(|| A::Error::custom("null i18n locale"))?;
                result.insert(tag, entry);
            }
            Ok(result)
        }
    }
    d.deserialize_any(Locales(PhantomData))
}
