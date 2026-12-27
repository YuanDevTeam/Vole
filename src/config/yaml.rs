//! Bounded YAML 1.2 parsing, dynamic value representation, and formatted emission
//! backed by pure-Rust `serde-saphyr`.

use std::{
    borrow::Cow,
    fmt,
    hash::{Hash, Hasher},
    ops::{Index, IndexMut},
};

use indexmap::{Equivalent, IndexMap, map::Entry};
use serde::{
    Deserialize, Serialize,
    de::{
        self, DeserializeOwned, DeserializeSeed, Deserializer as _, EnumAccess, MapAccess,
        SeqAccess, VariantAccess, Visitor,
    },
    ser::{
        self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
        SerializeTupleStruct, SerializeTupleVariant,
    },
};

use crate::{Result, VoleError};

use super::MAX_CONFIG_BYTES;

/// YAML parsing, serialization, or value-conversion error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl de::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl ser::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl From<serde_saphyr::Error> for Error {
    fn from(error: serde_saphyr::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<serde_saphyr::SerializeError> for Error {
    fn from(error: serde_saphyr::SerializeError) -> Self {
        Self(error.to_string())
    }
}

/// Ordered sequence of YAML values.
pub type Sequence = Vec<Value>;

/// Numeric YAML scalar preserving signed/unsigned integer and floating-point kinds.
#[derive(Clone, Debug)]
pub struct Number(NumberRepr);

#[derive(Clone, Copy, Debug)]
enum NumberRepr {
    PosInt(u64),
    NegInt(i64),
    Float(f64),
}

impl Number {
    pub fn is_i64(&self) -> bool {
        match self.0 {
            NumberRepr::PosInt(v) => v <= i64::MAX as u64,
            NumberRepr::NegInt(_) => true,
            NumberRepr::Float(_) => false,
        }
    }

    pub fn is_u64(&self) -> bool {
        matches!(self.0, NumberRepr::PosInt(_))
    }

    pub fn is_f64(&self) -> bool {
        matches!(self.0, NumberRepr::Float(_))
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self.0 {
            NumberRepr::PosInt(v) => i64::try_from(v).ok(),
            NumberRepr::NegInt(v) => Some(v),
            NumberRepr::Float(_) => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self.0 {
            NumberRepr::PosInt(v) => Some(v),
            NumberRepr::NegInt(_) | NumberRepr::Float(_) => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self.0 {
            NumberRepr::PosInt(v) => Some(v as f64),
            NumberRepr::NegInt(v) => Some(v as f64),
            NumberRepr::Float(v) => Some(v),
        }
    }
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (NumberRepr::PosInt(a), NumberRepr::PosInt(b)) => a == b,
            (NumberRepr::NegInt(a), NumberRepr::NegInt(b)) => a == b,
            (NumberRepr::Float(a), NumberRepr::Float(b)) => (a.is_nan() && b.is_nan()) || a == b,
            _ => false,
        }
    }
}

impl Eq for Number {}

impl Hash for Number {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.0 {
            NumberRepr::PosInt(v) => {
                0u8.hash(state);
                v.hash(state);
            }
            NumberRepr::NegInt(v) => {
                1u8.hash(state);
                v.hash(state);
            }
            NumberRepr::Float(v) => {
                2u8.hash(state);
                let bits = if v == 0.0 {
                    0.0_f64.to_bits()
                } else if v.is_nan() {
                    f64::NAN.to_bits()
                } else {
                    v.to_bits()
                };
                bits.hash(state);
            }
        }
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            NumberRepr::PosInt(v) => write!(f, "{v}"),
            NumberRepr::NegInt(v) => write!(f, "{v}"),
            NumberRepr::Float(v) => {
                if v.is_nan() {
                    f.write_str(".nan")
                } else if v.is_infinite() {
                    if v.is_sign_negative() {
                        f.write_str("-.inf")
                    } else {
                        f.write_str(".inf")
                    }
                } else {
                    write!(f, "{v}")
                }
            }
        }
    }
}

macro_rules! impl_number_from_unsigned {
    ($($ty:ty),*) => {
        $(
            impl From<$ty> for Number {
                fn from(value: $ty) -> Self {
                    Self(NumberRepr::PosInt(value as u64))
                }
            }
        )*
    };
}

macro_rules! impl_number_from_signed {
    ($($ty:ty),*) => {
        $(
            impl From<$ty> for Number {
                fn from(value: $ty) -> Self {
                    let value = value as i64;
                    if value >= 0 {
                        Self(NumberRepr::PosInt(value as u64))
                    } else {
                        Self(NumberRepr::NegInt(value))
                    }
                }
            }
        )*
    };
}

impl_number_from_unsigned!(u8, u16, u32, u64, usize);
impl_number_from_signed!(i8, i16, i32, i64, isize);

impl From<f32> for Number {
    fn from(value: f32) -> Self {
        Self(NumberRepr::Float(f64::from(value)))
    }
}

impl From<f64> for Number {
    fn from(value: f64) -> Self {
        Self(NumberRepr::Float(value))
    }
}

impl Serialize for Number {
    fn serialize<S: ser::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {
            NumberRepr::PosInt(v) => serializer.serialize_u64(v),
            NumberRepr::NegInt(v) => serializer.serialize_i64(v),
            NumberRepr::Float(v) => serializer.serialize_f64(v),
        }
    }
}

impl<'de> Deserialize<'de> for Number {
    fn deserialize<D: de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct NumberVisitor;
        impl Visitor<'_> for NumberVisitor {
            type Value = Number;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML number")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(Number::from(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(Number::from(v))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(Number::from(v))
            }
        }
        deserializer.deserialize_any(NumberVisitor)
    }
}

/// Order-preserving YAML mapping backed by `IndexMap`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mapping(IndexMap<Value, Value>);

impl Mapping {
    pub fn new() -> Self {
        Self(IndexMap::new())
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self(IndexMap::with_capacity(capacity))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn contains_key<K: MappingKey>(&self, key: K) -> bool {
        key.contains_in(&self.0)
    }

    pub fn get<K: MappingKey>(&self, key: K) -> Option<&Value> {
        key.get_from(&self.0)
    }

    pub fn get_mut<K: MappingKey>(&mut self, key: K) -> Option<&mut Value> {
        key.get_mut_from(&mut self.0)
    }

    pub fn insert(&mut self, key: Value, value: Value) -> Option<Value> {
        self.0.insert(key, value)
    }

    /// Order-preserving removal of a mapping entry by key.
    pub fn remove<K: MappingKey>(&mut self, key: K) -> Option<Value> {
        key.remove_from(&mut self.0)
    }

    pub fn shift_remove<K: MappingKey>(&mut self, key: K) -> Option<Value> {
        key.remove_from(&mut self.0)
    }

    pub fn entry(&mut self, key: Value) -> Entry<'_, Value, Value> {
        self.0.entry(key)
    }

    pub fn retain<F>(&mut self, keep: F)
    where
        F: FnMut(&Value, &mut Value) -> bool,
    {
        self.0.retain(keep);
    }

    pub fn keys(&self) -> indexmap::map::Keys<'_, Value, Value> {
        self.0.keys()
    }

    pub fn values(&self) -> indexmap::map::Values<'_, Value, Value> {
        self.0.values()
    }

    pub fn values_mut(&mut self) -> indexmap::map::ValuesMut<'_, Value, Value> {
        self.0.values_mut()
    }

    pub fn iter(&self) -> indexmap::map::Iter<'_, Value, Value> {
        self.0.iter()
    }

    pub fn iter_mut(&mut self) -> indexmap::map::IterMut<'_, Value, Value> {
        self.0.iter_mut()
    }
}

impl Hash for Mapping {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Order-independent hash matching IndexMap's order-independent Eq.
        self.0.len().hash(state);
        let mut combined = 0u64;
        for (key, value) in &self.0 {
            let mut entry_hasher = std::collections::hash_map::DefaultHasher::new();
            key.hash(&mut entry_hasher);
            value.hash(&mut entry_hasher);
            combined ^= entry_hasher.finish();
        }
        combined.hash(state);
    }
}

impl IntoIterator for Mapping {
    type Item = (Value, Value);
    type IntoIter = indexmap::map::IntoIter<Value, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Mapping {
    type Item = (&'a Value, &'a Value);
    type IntoIter = indexmap::map::Iter<'a, Value, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a mut Mapping {
    type Item = (&'a Value, &'a mut Value);
    type IntoIter = indexmap::map::IterMut<'a, Value, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

impl FromIterator<(Value, Value)> for Mapping {
    fn from_iter<T: IntoIterator<Item = (Value, Value)>>(iter: T) -> Self {
        Self(IndexMap::from_iter(iter))
    }
}

impl Extend<(Value, Value)> for Mapping {
    fn extend<T: IntoIterator<Item = (Value, Value)>>(&mut self, iter: T) {
        self.0.extend(iter);
    }
}

impl<Q> Index<&Q> for Mapping
where
    Q: ?Sized + Hash + Equivalent<Value>,
{
    type Output = Value;

    fn index(&self, key: &Q) -> &Self::Output {
        self.0.get(key).expect("key not found in YAML mapping")
    }
}

impl Serialize for Mapping {
    fn serialize<S: ser::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Mapping {
    fn deserialize<D: de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MappingVisitor;
        impl<'de> Visitor<'de> for MappingVisitor {
            type Value = Mapping;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML mapping")
            }

            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(Mapping::new())
            }

            fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(Mapping::new())
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut access: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut map = Mapping::with_capacity(access.size_hint().unwrap_or(0));
                while let Some((key, value)) = access.next_entry()? {
                    map.insert(key, value);
                }
                Ok(map)
            }
        }
        deserializer.deserialize_map(MappingVisitor)
    }
}

/// Dynamic YAML value preserving mapping key insertion order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Sequence(Sequence),
    Mapping(Mapping),
}

// Hash `Value::String(s)` identically to `s: &str` so `str`, `&str`, and `String`
// satisfy `indexmap::Equivalent<Value>` for zero-allocation lookups.
impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::String(s) => s.hash(state),
            Self::Null => 0u8.hash(state),
            Self::Bool(b) => {
                1u8.hash(state);
                b.hash(state);
            }
            Self::Number(n) => {
                2u8.hash(state);
                n.hash(state);
            }
            Self::Sequence(seq) => {
                3u8.hash(state);
                seq.hash(state);
            }
            Self::Mapping(map) => {
                4u8.hash(state);
                map.hash(state);
            }
        }
    }
}

impl Equivalent<Value> for str {
    fn equivalent(&self, key: &Value) -> bool {
        matches!(key, Value::String(s) if s == self)
    }
}

impl Equivalent<Value> for &str {
    fn equivalent(&self, key: &Value) -> bool {
        matches!(key, Value::String(s) if s == *self)
    }
}

impl Equivalent<Value> for String {
    fn equivalent(&self, key: &Value) -> bool {
        matches!(key, Value::String(s) if s == self)
    }
}

pub trait MappingKey: private::Sealed {
    fn contains_in(&self, map: &IndexMap<Value, Value>) -> bool;
    fn get_from<'a>(&self, map: &'a IndexMap<Value, Value>) -> Option<&'a Value>;
    fn get_mut_from<'a>(&self, map: &'a mut IndexMap<Value, Value>) -> Option<&'a mut Value>;
    fn remove_from(&self, map: &mut IndexMap<Value, Value>) -> Option<Value>;
}

impl MappingKey for str {
    fn contains_in(&self, map: &IndexMap<Value, Value>) -> bool {
        map.contains_key(self)
    }
    fn get_from<'a>(&self, map: &'a IndexMap<Value, Value>) -> Option<&'a Value> {
        map.get(self)
    }
    fn get_mut_from<'a>(&self, map: &'a mut IndexMap<Value, Value>) -> Option<&'a mut Value> {
        map.get_mut(self)
    }
    fn remove_from(&self, map: &mut IndexMap<Value, Value>) -> Option<Value> {
        map.shift_remove(self)
    }
}

impl MappingKey for String {
    fn contains_in(&self, map: &IndexMap<Value, Value>) -> bool {
        map.contains_key(self.as_str())
    }
    fn get_from<'a>(&self, map: &'a IndexMap<Value, Value>) -> Option<&'a Value> {
        map.get(self.as_str())
    }
    fn get_mut_from<'a>(&self, map: &'a mut IndexMap<Value, Value>) -> Option<&'a mut Value> {
        map.get_mut(self.as_str())
    }
    fn remove_from(&self, map: &mut IndexMap<Value, Value>) -> Option<Value> {
        map.shift_remove(self.as_str())
    }
}

impl MappingKey for Value {
    fn contains_in(&self, map: &IndexMap<Value, Value>) -> bool {
        map.contains_key(self)
    }
    fn get_from<'a>(&self, map: &'a IndexMap<Value, Value>) -> Option<&'a Value> {
        map.get(self)
    }
    fn get_mut_from<'a>(&self, map: &'a mut IndexMap<Value, Value>) -> Option<&'a mut Value> {
        map.get_mut(self)
    }
    fn remove_from(&self, map: &mut IndexMap<Value, Value>) -> Option<Value> {
        map.shift_remove(self)
    }
}

impl<T: ?Sized + MappingKey> MappingKey for &T {
    fn contains_in(&self, map: &IndexMap<Value, Value>) -> bool {
        (**self).contains_in(map)
    }
    fn get_from<'a>(&self, map: &'a IndexMap<Value, Value>) -> Option<&'a Value> {
        (**self).get_from(map)
    }
    fn get_mut_from<'a>(&self, map: &'a mut IndexMap<Value, Value>) -> Option<&'a mut Value> {
        (**self).get_mut_from(map)
    }
    fn remove_from(&self, map: &mut IndexMap<Value, Value>) -> Option<Value> {
        (**self).remove_from(map)
    }
}

impl PartialEq<str> for Value {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == Some(other)
    }
}

impl PartialEq<&str> for Value {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}

impl PartialEq<String> for Value {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == Some(other.as_str())
    }
}

impl PartialEq<bool> for Value {
    fn eq(&self, other: &bool) -> bool {
        self.as_bool() == Some(*other)
    }
}

macro_rules! impl_value_partial_eq_int {
    ($($ty:ty),*) => {
        $(
            impl PartialEq<$ty> for Value {
                fn eq(&self, other: &$ty) -> bool {
                    matches!(self, Self::Number(n) if *n == Number::from(*other))
                }
            }
        )*
    };
}

impl_value_partial_eq_int!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize, f32, f64);

pub trait ValueIndex: private::Sealed {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value>;
    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value>;
    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value;
}

mod private {
    pub trait Sealed {}
    impl Sealed for usize {}
    impl Sealed for str {}
    impl Sealed for String {}
    impl Sealed for super::Value {}
    impl<T: ?Sized + Sealed> Sealed for &T {}
}

impl ValueIndex for usize {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        v.as_sequence().and_then(|seq| seq.get(*self))
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        v.as_sequence_mut().and_then(|seq| seq.get_mut(*self))
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        match v {
            Value::Sequence(seq) => &mut seq[*self],
            _ => panic!("cannot index non-sequence YAML value with usize"),
        }
    }
}

impl ValueIndex for str {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        v.as_mapping().and_then(|map| map.get(self))
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        v.as_mapping_mut().and_then(|map| map.get_mut(self))
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        if matches!(v, Value::Null) {
            *v = Value::Mapping(Mapping::new());
        }
        match v {
            Value::Mapping(map) => map
                .entry(Value::String(self.to_owned()))
                .or_insert(Value::Null),
            _ => panic!("cannot index non-mapping YAML value with string key"),
        }
    }
}

impl ValueIndex for String {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        self.as_str().index_into(v)
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        self.as_str().index_into_mut(v)
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        self.as_str().index_or_insert(v)
    }
}

impl ValueIndex for Value {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        v.as_mapping().and_then(|map| map.get(self))
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        v.as_mapping_mut().and_then(|map| map.get_mut(self))
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        if matches!(v, Value::Null) {
            *v = Value::Mapping(Mapping::new());
        }
        match v {
            Value::Mapping(map) => map.entry(self.clone()).or_insert(Value::Null),
            _ => panic!("cannot index non-mapping YAML value with YAML key"),
        }
    }
}

impl<T: ?Sized + ValueIndex> ValueIndex for &T {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        (**self).index_into(v)
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        (**self).index_into_mut(v)
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        (**self).index_or_insert(v)
    }
}

impl<I: ValueIndex> Index<I> for Value {
    type Output = Value;

    fn index(&self, index: I) -> &Self::Output {
        static NULL: Value = Value::Null;
        index.index_into(self).unwrap_or(&NULL)
    }
}

impl<I: ValueIndex> IndexMut<I> for Value {
    fn index_mut(&mut self, index: I) -> &mut Self::Output {
        index.index_or_insert(self)
    }
}

impl Value {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn is_bool(&self) -> bool {
        matches!(self, Self::Bool(_))
    }

    pub fn is_number(&self) -> bool {
        matches!(self, Self::Number(_))
    }

    pub fn is_i64(&self) -> bool {
        matches!(self, Self::Number(n) if n.is_i64())
    }

    pub fn is_u64(&self) -> bool {
        matches!(self, Self::Number(n) if n.is_u64())
    }

    pub fn is_f64(&self) -> bool {
        matches!(self, Self::Number(n) if n.is_f64())
    }

    pub fn is_string(&self) -> bool {
        matches!(self, Self::String(_))
    }

    pub fn is_sequence(&self) -> bool {
        matches!(self, Self::Sequence(_))
    }

    pub fn is_mapping(&self) -> bool {
        matches!(self, Self::Mapping(_))
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) => n.as_i64(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => n.as_f64(),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_sequence(&self) -> Option<&Sequence> {
        match self {
            Self::Sequence(seq) => Some(seq),
            _ => None,
        }
    }

    pub fn as_sequence_mut(&mut self) -> Option<&mut Sequence> {
        match self {
            Self::Sequence(seq) => Some(seq),
            _ => None,
        }
    }

    pub fn as_mapping(&self) -> Option<&Mapping> {
        match self {
            Self::Mapping(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_mapping_mut(&mut self) -> Option<&mut Mapping> {
        match self {
            Self::Mapping(map) => Some(map),
            _ => None,
        }
    }

    pub fn get<I: ValueIndex>(&self, index: I) -> Option<&Value> {
        index.index_into(self)
    }

    pub fn get_mut<I: ValueIndex>(&mut self, index: I) -> Option<&mut Value> {
        index.index_into_mut(self)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<Cow<'_, str>> for Value {
    fn from(v: Cow<'_, str>) -> Self {
        Self::String(v.into_owned())
    }
}

impl From<Number> for Value {
    fn from(v: Number) -> Self {
        Self::Number(v)
    }
}

impl From<Sequence> for Value {
    fn from(v: Sequence) -> Self {
        Self::Sequence(v)
    }
}

impl From<Mapping> for Value {
    fn from(v: Mapping) -> Self {
        Self::Mapping(v)
    }
}

macro_rules! impl_value_from_number {
    ($($ty:ty),*) => {
        $(
            impl From<$ty> for Value {
                fn from(v: $ty) -> Self {
                    Self::Number(Number::from(v))
                }
            }
        )*
    };
}

impl_value_from_number!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize, f32, f64);

impl<T: Into<Value>> FromIterator<T> for Value {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::Sequence(iter.into_iter().map(Into::into).collect())
    }
}

impl Serialize for Value {
    fn serialize<S: ser::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Number(n) => n.serialize(serializer),
            Self::String(s) => serializer.serialize_str(s),
            Self::Sequence(seq) => seq.serialize(serializer),
            Self::Mapping(map) => map.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid YAML value")
            }

            fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_none<E: de::Error>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_some<D: de::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> std::result::Result<Value, D::Error> {
                Value::deserialize(deserializer)
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Value, E> {
                Ok(Value::Number(Number::from(v)))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Value, E> {
                Ok(Value::Number(Number::from(v)))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Value, E> {
                Ok(Value::Number(Number::from(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Value, E> {
                Ok(Value::String(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut values = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(item) = seq.next_element()? {
                    values.push(item);
                }
                Ok(Value::Sequence(values))
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut access: A,
            ) -> std::result::Result<Value, A::Error> {
                let mut map = Mapping::with_capacity(access.size_hint().unwrap_or(0));
                while let Some((key, value)) = access.next_entry()? {
                    map.insert(key, value);
                }
                Ok(Value::Mapping(map))
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

// ---------------------------------------------------------------------------
// `serde::Deserializer` implementation for `Value` (supports `from_value` and
// direct Deserializer use such as `i18n::localized_map`)
// ---------------------------------------------------------------------------

impl Value {
    fn unexpected(&self) -> de::Unexpected<'_> {
        match self {
            Self::Null => de::Unexpected::Unit,
            Self::Bool(b) => de::Unexpected::Bool(*b),
            Self::Number(Number(NumberRepr::PosInt(u))) => de::Unexpected::Unsigned(*u),
            Self::Number(Number(NumberRepr::NegInt(i))) => de::Unexpected::Signed(*i),
            Self::Number(Number(NumberRepr::Float(f))) => de::Unexpected::Float(*f),
            Self::String(s) => de::Unexpected::Str(s),
            Self::Sequence(_) => de::Unexpected::Seq,
            Self::Mapping(_) => de::Unexpected::Map,
        }
    }
}

impl<'de> de::Deserializer<'de> for Value {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Null => visitor.visit_unit(),
            Self::Bool(b) => visitor.visit_bool(b),
            Self::Number(Number(NumberRepr::PosInt(u))) => visitor.visit_u64(u),
            Self::Number(Number(NumberRepr::NegInt(i))) => visitor.visit_i64(i),
            Self::Number(Number(NumberRepr::Float(f))) => visitor.visit_f64(f),
            Self::String(s) => visitor.visit_string(s),
            Self::Sequence(seq) => {
                let mut seq_de = SeqDeserializer {
                    iter: seq.into_iter(),
                };
                let value = visitor.visit_seq(&mut seq_de)?;
                if seq_de.iter.next().is_some() {
                    return Err(Error::new("trailing elements in YAML sequence"));
                }
                Ok(value)
            }
            Self::Mapping(map) => {
                let mut map_de = MapDeserializer {
                    iter: map.into_iter(),
                    value: None,
                };
                let value = visitor.visit_map(&mut map_de)?;
                if map_de.iter.next().is_some() {
                    return Err(Error::new("trailing entries in YAML mapping"));
                }
                Ok(value)
            }
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Bool(b) => visitor.visit_bool(b),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Number(Number(NumberRepr::PosInt(u))) => visitor.visit_u64(u),
            Self::Number(Number(NumberRepr::NegInt(i))) => visitor.visit_i64(i),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }
    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Number(Number(NumberRepr::PosInt(u))) => visitor.visit_u64(u),
            Self::Number(Number(NumberRepr::NegInt(i))) => visitor.visit_i64(i),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }
    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_f64(visitor)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Number(n) => visitor.visit_f64(n.as_f64().unwrap()),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_string(visitor)
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_string(visitor)
    }
    fn deserialize_string<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self {
            Self::String(s) => visitor.visit_string(s),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_byte_buf(visitor)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self {
            Self::String(s) => visitor.visit_string(s),
            Self::Sequence(_) => self.deserialize_seq(visitor),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Null => visitor.visit_none(),
            other => visitor.visit_some(other),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Null => visitor.visit_unit(),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Sequence(_) => self.deserialize_any(visitor),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Self::Mapping(_) => self.deserialize_any(visitor),
            Self::Null => Value::Mapping(Mapping::new()).deserialize_any(visitor),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self {
            Self::String(variant) => visitor.visit_enum(EnumDeserializer {
                variant,
                value: None,
            }),
            Self::Mapping(map) => {
                let mut iter = map.into_iter();
                let Some((key, value)) = iter.next() else {
                    return Err(Error::new("expected a single-entry mapping for enum"));
                };
                if iter.next().is_some() {
                    return Err(Error::new("expected a single-entry mapping for enum"));
                }
                let Value::String(variant) = key else {
                    return Err(Error::new("enum variant key must be a string"));
                };
                visitor.visit_enum(EnumDeserializer {
                    variant,
                    value: Some(value),
                })
            }
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_string(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        visitor.visit_unit()
    }
}

impl<'de> de::Deserializer<'de> for &'de Value {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Null => visitor.visit_unit(),
            Value::Bool(b) => visitor.visit_bool(*b),
            Value::Number(Number(NumberRepr::PosInt(u))) => visitor.visit_u64(*u),
            Value::Number(Number(NumberRepr::NegInt(i))) => visitor.visit_i64(*i),
            Value::Number(Number(NumberRepr::Float(f))) => visitor.visit_f64(*f),
            Value::String(s) => visitor.visit_borrowed_str(s.as_str()),
            Value::Sequence(seq) => {
                let mut seq_de = SeqRefDeserializer { iter: seq.iter() };
                let value = visitor.visit_seq(&mut seq_de)?;
                if seq_de.iter.next().is_some() {
                    return Err(Error::new("trailing elements in YAML sequence"));
                }
                Ok(value)
            }
            Value::Mapping(map) => {
                let mut map_de = MapRefDeserializer {
                    iter: map.iter(),
                    value: None,
                };
                let value = visitor.visit_map(&mut map_de)?;
                if map_de.iter.next().is_some() {
                    return Err(Error::new("trailing entries in YAML mapping"));
                }
                Ok(value)
            }
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Bool(b) => visitor.visit_bool(*b),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Number(Number(NumberRepr::PosInt(u))) => visitor.visit_u64(*u),
            Value::Number(Number(NumberRepr::NegInt(i))) => visitor.visit_i64(*i),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }
    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_i64(visitor)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Number(Number(NumberRepr::PosInt(u))) => visitor.visit_u64(*u),
            Value::Number(Number(NumberRepr::NegInt(i))) => visitor.visit_i64(*i),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }
    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_u64(visitor)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_f64(visitor)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Number(n) => visitor.visit_f64(n.as_f64().unwrap()),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::String(s) => visitor.visit_borrowed_str(s.as_str()),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }
    fn deserialize_string<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self {
            Value::String(s) => visitor.visit_borrowed_str(s.as_str()),
            Value::Sequence(_) => self.deserialize_seq(visitor),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Null => visitor.visit_none(),
            other => visitor.visit_some(other),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Null => visitor.visit_unit(),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Sequence(_) => self.deserialize_any(visitor),
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, Error> {
        match self {
            Value::Mapping(_) => self.deserialize_any(visitor),
            Value::Null => {
                static EMPTY: std::sync::LazyLock<Value> =
                    std::sync::LazyLock::new(|| Value::Mapping(Mapping::new()));
                (&*EMPTY).deserialize_any(visitor)
            }
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self {
            Value::String(variant) => visitor.visit_enum(EnumRefDeserializer {
                variant: variant.as_str(),
                value: None,
            }),
            Value::Mapping(map) => {
                let mut iter = map.iter();
                let Some((key, value)) = iter.next() else {
                    return Err(Error::new("expected a single-entry mapping for enum"));
                };
                if iter.next().is_some() {
                    return Err(Error::new("expected a single-entry mapping for enum"));
                }
                let Value::String(variant) = key else {
                    return Err(Error::new("enum variant key must be a string"));
                };
                visitor.visit_enum(EnumRefDeserializer {
                    variant: variant.as_str(),
                    value: Some(value),
                })
            }
            other => Err(de::Error::invalid_type(other.unexpected(), &visitor)),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        visitor.visit_unit()
    }
}

struct SeqRefDeserializer<'de> {
    iter: std::slice::Iter<'de, Value>,
}

impl<'de> SeqAccess<'de> for SeqRefDeserializer<'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> std::result::Result<Option<T::Value>, Error> {
        match self.iter.next() {
            Some(value) => seed.deserialize(value).map(Some),
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct MapRefDeserializer<'de> {
    iter: indexmap::map::Iter<'de, Value, Value>,
    value: Option<&'de Value>,
}

impl<'de> MapAccess<'de> for MapRefDeserializer<'de> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> std::result::Result<Option<K::Value>, Error> {
        match self.iter.next() {
            Some((key, value)) => {
                self.value = Some(value);
                seed.deserialize(key).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> std::result::Result<V::Value, Error> {
        match self.value.take() {
            Some(value) => seed.deserialize(value),
            None => Err(Error::new("YAML map value missing")),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct EnumRefDeserializer<'de> {
    variant: &'de str,
    value: Option<&'de Value>,
}

impl<'de> EnumAccess<'de> for EnumRefDeserializer<'de> {
    type Error = Error;
    type Variant = VariantRefDeserializer<'de>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> std::result::Result<(V::Value, Self::Variant), Error> {
        let variant = seed.deserialize(de::value::BorrowedStrDeserializer::<Error>::new(
            self.variant,
        ))?;
        Ok((variant, VariantRefDeserializer { value: self.value }))
    }
}

struct VariantRefDeserializer<'de> {
    value: Option<&'de Value>,
}

impl<'de> VariantAccess<'de> for VariantRefDeserializer<'de> {
    type Error = Error;

    fn unit_variant(self) -> std::result::Result<(), Error> {
        match self.value {
            None | Some(Value::Null) => Ok(()),
            Some(other) => Err(de::Error::invalid_type(other.unexpected(), &"unit variant")),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> std::result::Result<T::Value, Error> {
        match self.value {
            Some(value) => seed.deserialize(value),
            None => Err(de::Error::invalid_type(
                de::Unexpected::UnitVariant,
                &"newtype variant",
            )),
        }
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self.value {
            Some(value @ Value::Sequence(_)) => value.deserialize_any(visitor),
            Some(other) => Err(de::Error::invalid_type(
                other.unexpected(),
                &"tuple variant",
            )),
            None => Err(de::Error::invalid_type(
                de::Unexpected::UnitVariant,
                &"tuple variant",
            )),
        }
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self.value {
            Some(value @ Value::Mapping(_)) => value.deserialize_any(visitor),
            Some(Value::Null) => {
                static EMPTY: std::sync::LazyLock<Value> =
                    std::sync::LazyLock::new(|| Value::Mapping(Mapping::new()));
                (&*EMPTY).deserialize_any(visitor)
            }
            Some(other) => Err(de::Error::invalid_type(
                other.unexpected(),
                &"struct variant",
            )),
            None => Err(de::Error::invalid_type(
                de::Unexpected::UnitVariant,
                &"struct variant",
            )),
        }
    }
}

struct SeqDeserializer {
    iter: std::vec::IntoIter<Value>,
}

impl<'de> SeqAccess<'de> for SeqDeserializer {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> std::result::Result<Option<T::Value>, Error> {
        match self.iter.next() {
            Some(value) => seed.deserialize(value).map(Some),
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct MapDeserializer {
    iter: indexmap::map::IntoIter<Value, Value>,
    value: Option<Value>,
}

impl<'de> MapAccess<'de> for MapDeserializer {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> std::result::Result<Option<K::Value>, Error> {
        match self.iter.next() {
            Some((key, value)) => {
                self.value = Some(value);
                seed.deserialize(key).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> std::result::Result<V::Value, Error> {
        match self.value.take() {
            Some(value) => seed.deserialize(value),
            None => Err(Error::new("YAML map value missing")),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

struct EnumDeserializer {
    variant: String,
    value: Option<Value>,
}

impl<'de> EnumAccess<'de> for EnumDeserializer {
    type Error = Error;
    type Variant = VariantDeserializer;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> std::result::Result<(V::Value, Self::Variant), Error> {
        let variant =
            seed.deserialize(de::value::StringDeserializer::<Error>::new(self.variant))?;
        Ok((variant, VariantDeserializer { value: self.value }))
    }
}

struct VariantDeserializer {
    value: Option<Value>,
}

impl<'de> VariantAccess<'de> for VariantDeserializer {
    type Error = Error;

    fn unit_variant(self) -> std::result::Result<(), Error> {
        match self.value {
            None | Some(Value::Null) => Ok(()),
            Some(other) => Err(de::Error::invalid_type(other.unexpected(), &"unit variant")),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> std::result::Result<T::Value, Error> {
        match self.value {
            Some(value) => seed.deserialize(value),
            None => Err(de::Error::invalid_type(
                de::Unexpected::UnitVariant,
                &"newtype variant",
            )),
        }
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self.value {
            Some(Value::Sequence(seq)) => Value::Sequence(seq).deserialize_any(visitor),
            Some(other) => Err(de::Error::invalid_type(
                other.unexpected(),
                &"tuple variant",
            )),
            None => Err(de::Error::invalid_type(
                de::Unexpected::UnitVariant,
                &"tuple variant",
            )),
        }
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Error> {
        match self.value {
            Some(Value::Mapping(map)) => Value::Mapping(map).deserialize_any(visitor),
            Some(Value::Null) => Value::Mapping(Mapping::new()).deserialize_any(visitor),
            Some(other) => Err(de::Error::invalid_type(
                other.unexpected(),
                &"struct variant",
            )),
            None => Err(de::Error::invalid_type(
                de::Unexpected::UnitVariant,
                &"struct variant",
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// `serde::Serializer` implementation producing `Value` (supports `to_value`)
// ---------------------------------------------------------------------------

struct ValueSerializer;

impl ser::Serializer for ValueSerializer {
    type Ok = Value;
    type Error = Error;
    type SerializeSeq = ValueSeqSerializer;
    type SerializeTuple = ValueSeqSerializer;
    type SerializeTupleStruct = ValueSeqSerializer;
    type SerializeTupleVariant = ValueTupleVariantSerializer;
    type SerializeMap = ValueMapSerializer;
    type SerializeStruct = ValueMapSerializer;
    type SerializeStructVariant = ValueStructVariantSerializer;

    fn serialize_bool(self, v: bool) -> std::result::Result<Value, Error> {
        Ok(Value::Bool(v))
    }
    fn serialize_i8(self, v: i8) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_i16(self, v: i16) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_i32(self, v: i32) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_i64(self, v: i64) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_i128(self, v: i128) -> std::result::Result<Value, Error> {
        i64::try_from(v)
            .map(Value::from)
            .map_err(|_| Error::new("i128 out of YAML range"))
    }
    fn serialize_u8(self, v: u8) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_u16(self, v: u16) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_u32(self, v: u32) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_u64(self, v: u64) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_u128(self, v: u128) -> std::result::Result<Value, Error> {
        u64::try_from(v)
            .map(Value::from)
            .map_err(|_| Error::new("u128 out of YAML range"))
    }
    fn serialize_f32(self, v: f32) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_f64(self, v: f64) -> std::result::Result<Value, Error> {
        Ok(Value::from(v))
    }
    fn serialize_char(self, v: char) -> std::result::Result<Value, Error> {
        Ok(Value::String(v.to_string()))
    }
    fn serialize_str(self, v: &str) -> std::result::Result<Value, Error> {
        Ok(Value::String(v.to_owned()))
    }
    fn serialize_bytes(self, v: &[u8]) -> std::result::Result<Value, Error> {
        Ok(Value::Sequence(
            v.iter().copied().map(Value::from).collect(),
        ))
    }
    fn serialize_none(self) -> std::result::Result<Value, Error> {
        Ok(Value::Null)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> std::result::Result<Value, Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> std::result::Result<Value, Error> {
        Ok(Value::Null)
    }
    fn serialize_unit_struct(self, _name: &'static str) -> std::result::Result<Value, Error> {
        Ok(Value::Null)
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> std::result::Result<Value, Error> {
        Ok(Value::String(variant.to_owned()))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> std::result::Result<Value, Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> std::result::Result<Value, Error> {
        let mut map = Mapping::with_capacity(1);
        map.insert(Value::String(variant.to_owned()), value.serialize(self)?);
        Ok(Value::Mapping(map))
    }
    fn serialize_seq(self, len: Option<usize>) -> std::result::Result<Self::SerializeSeq, Error> {
        Ok(ValueSeqSerializer {
            vec: Vec::with_capacity(len.unwrap_or(0)),
        })
    }
    fn serialize_tuple(self, len: usize) -> std::result::Result<Self::SerializeTuple, Error> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeTupleStruct, Error> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeTupleVariant, Error> {
        Ok(ValueTupleVariantSerializer {
            variant: variant.to_owned(),
            vec: Vec::with_capacity(len),
        })
    }
    fn serialize_map(self, len: Option<usize>) -> std::result::Result<Self::SerializeMap, Error> {
        Ok(ValueMapSerializer {
            map: Mapping::with_capacity(len.unwrap_or(0)),
            next_key: None,
        })
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeStruct, Error> {
        self.serialize_map(Some(len))
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> std::result::Result<Self::SerializeStructVariant, Error> {
        Ok(ValueStructVariantSerializer {
            variant: variant.to_owned(),
            map: Mapping::with_capacity(len),
        })
    }
}

struct ValueSeqSerializer {
    vec: Vec<Value>,
}

impl SerializeSeq for ValueSeqSerializer {
    type Ok = Value;
    type Error = Error;
    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Error> {
        self.vec.push(value.serialize(ValueSerializer)?);
        Ok(())
    }
    fn end(self) -> std::result::Result<Value, Error> {
        Ok(Value::Sequence(self.vec))
    }
}

impl SerializeTuple for ValueSeqSerializer {
    type Ok = Value;
    type Error = Error;
    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Error> {
        SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> std::result::Result<Value, Error> {
        SerializeSeq::end(self)
    }
}

impl SerializeTupleStruct for ValueSeqSerializer {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Error> {
        SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> std::result::Result<Value, Error> {
        SerializeSeq::end(self)
    }
}

struct ValueTupleVariantSerializer {
    variant: String,
    vec: Vec<Value>,
}

impl SerializeTupleVariant for ValueTupleVariantSerializer {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Error> {
        self.vec.push(value.serialize(ValueSerializer)?);
        Ok(())
    }
    fn end(self) -> std::result::Result<Value, Error> {
        let mut map = Mapping::with_capacity(1);
        map.insert(Value::String(self.variant), Value::Sequence(self.vec));
        Ok(Value::Mapping(map))
    }
}

struct ValueMapSerializer {
    map: Mapping,
    next_key: Option<Value>,
}

impl SerializeMap for ValueMapSerializer {
    type Ok = Value;
    type Error = Error;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> std::result::Result<(), Error> {
        self.next_key = Some(key.serialize(ValueSerializer)?);
        Ok(())
    }
    fn serialize_value<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> std::result::Result<(), Error> {
        let key = self
            .next_key
            .take()
            .ok_or_else(|| Error::new("serialize_value called before serialize_key"))?;
        self.map.insert(key, value.serialize(ValueSerializer)?);
        Ok(())
    }
    fn end(self) -> std::result::Result<Value, Error> {
        Ok(Value::Mapping(self.map))
    }
}

impl SerializeStruct for ValueMapSerializer {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> std::result::Result<(), Error> {
        self.map.insert(
            Value::String(key.to_owned()),
            value.serialize(ValueSerializer)?,
        );
        Ok(())
    }
    fn end(self) -> std::result::Result<Value, Error> {
        Ok(Value::Mapping(self.map))
    }
}

struct ValueStructVariantSerializer {
    variant: String,
    map: Mapping,
}

impl SerializeStructVariant for ValueStructVariantSerializer {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> std::result::Result<(), Error> {
        self.map.insert(
            Value::String(key.to_owned()),
            value.serialize(ValueSerializer)?,
        );
        Ok(())
    }
    fn end(self) -> std::result::Result<Value, Error> {
        let mut outer = Mapping::with_capacity(1);
        outer.insert(Value::String(self.variant), Value::Mapping(self.map));
        Ok(Value::Mapping(outer))
    }
}

// ---------------------------------------------------------------------------
// `serde-saphyr` options and public crate entry points
// ---------------------------------------------------------------------------

fn parse_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_documents: 1,
            max_depth: 65,
            max_nodes: 524_288,
            enforce_alias_anchor_ratio: false,
        },
        strict_booleans: true,
        with_snippet: false,
        reject_unsupported_tags: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        merge_keys: serde_saphyr::MergeKeyPolicy::Merge,
    }
}

fn serializer_options() -> serde_saphyr::SerializerOptions {
    serde_saphyr::ser_options! {
        indent_step: 2,
        compact_list_indent: false,
        folded_wrap_chars: usize::MAX,
    }
}

pub fn from_str<T: DeserializeOwned>(s: &str) -> std::result::Result<T, Error> {
    serde_saphyr::from_str_with_options(s, parse_options()).map_err(Error::from)
}

pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> std::result::Result<T, Error> {
    serde_saphyr::from_slice_with_options(bytes, parse_options()).map_err(Error::from)
}

pub fn from_value<T: DeserializeOwned>(value: Value) -> std::result::Result<T, Error> {
    T::deserialize(value)
}

pub fn to_value<T: Serialize>(value: T) -> std::result::Result<Value, Error> {
    value.serialize(ValueSerializer)
}

pub fn to_string<T: Serialize>(value: &T) -> std::result::Result<String, Error> {
    serde_saphyr::to_string_with_options(value, serializer_options()).map_err(Error::from)
}

pub fn to_writer<W: std::io::Write, T: Serialize>(
    mut writer: W,
    value: &T,
) -> std::result::Result<(), Error> {
    serde_saphyr::to_io_writer_with_options(&mut writer, value, serializer_options())
        .map_err(Error::from)
}

/// Charge aliases while they are expanded, before allocating their values.
/// An input-size limit alone does not bound the materialized YAML tree.
pub(crate) fn parse(input: &[u8]) -> Result<Value> {
    parse_with_budget(input, &mut (MAX_CONFIG_BYTES * 4))
}

pub(crate) fn parse_with_budget(input: &[u8], budget: &mut usize) -> Result<Value> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(VoleError::InvalidConfig(format!(
            "configuration exceeds the {MAX_CONFIG_BYTES}-byte limit"
        )));
    }
    let value = serde_saphyr::with_deserializer_from_slice_with_options(
        input,
        parse_options(),
        |deserializer| BoundedValue { budget, depth: 0 }.deserialize(deserializer),
    )
    .map_err(|error| VoleError::InvalidConfig(error.to_string()))?;
    Ok(value)
}

struct BoundedValue<'a> {
    budget: &'a mut usize,
    depth: usize,
}

impl BoundedValue<'_> {
    fn charge<E: de::Error>(&mut self, bytes: usize) -> std::result::Result<(), E> {
        *self.budget = self
            .budget
            .checked_sub(bytes)
            .ok_or_else(|| E::custom("expanded YAML exceeds the configuration memory limit"))?;
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for BoundedValue<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(
        mut self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.depth > 64 {
            return Err(de::Error::custom("YAML nesting exceeds 64 levels"));
        }
        self.charge::<D::Error>(64)?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedValue<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("YAML data without custom tags")
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_str<E: de::Error>(mut self, value: &str) -> std::result::Result<Value, E> {
        self.charge::<E>(value.len())?;
        Ok(Value::String(value.to_owned()))
    }
    fn visit_string<E: de::Error>(mut self, value: String) -> std::result::Result<Value, E> {
        self.charge::<E>(value.len())?;
        Ok(Value::String(value))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(BoundedValue {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Sequence(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut values = Mapping::new();
        while let Some(key) = map.next_key_seed(BoundedValue {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            if !matches!(key, Value::String(_)) {
                return Err(de::Error::custom("YAML map keys must be strings"));
            }
            let value = map.next_value_seed(BoundedValue {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            if values.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate YAML map key"));
            }
        }
        Ok(Value::Mapping(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_block_sequences_with_two_space_indent_under_mappings() {
        let input = "dns:\n  enable: true\n  nameserver:\n    - tls://1.1.1.1\n    - https://dns.google/dns-query\nproxies:\n  - name: hk\n    type: ss\n";
        let value = parse(input.as_bytes()).unwrap();
        let rendered = to_string(&value).unwrap();
        assert!(rendered.contains("dns:\n  enable: true\n  nameserver:\n    - tls://1.1.1.1\n    - https://dns.google/dns-query\n"), "rendered:\n{rendered}");
        assert!(
            rendered.contains("proxies:\n  - name: hk\n    type: ss\n"),
            "rendered:\n{rendered}"
        );
    }

    #[test]
    fn preserves_yaml_12_booleans_and_expands_merge_keys() {
        let input = "defaults: &d\n  udp: true\n  country: NO\nnode:\n  <<: *d\n  name: on\n";
        let value = parse(input.as_bytes()).unwrap();
        assert_eq!(value["node"]["udp"], Value::Bool(true));
        assert_eq!(value["node"]["country"], Value::String("NO".into()));
        assert_eq!(value["node"]["name"], Value::String("on".into()));
    }

    #[test]
    fn allows_many_nodes_reusing_a_single_anchor_within_expansion_budget() {
        let mut input = String::from("common: &common\n  type: direct\n  udp: true\nproxies:\n");
        for i in 0..120 {
            use std::fmt::Write as _;
            let _ = writeln!(&mut input, "  - <<: *common\n    name: node-{i}");
        }
        let value = parse(input.as_bytes()).unwrap();
        let proxies = value["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 120);
        assert_eq!(proxies[119]["name"], Value::String("node-119".into()));
        assert_eq!(proxies[119]["udp"], Value::Bool(true));
    }
}
