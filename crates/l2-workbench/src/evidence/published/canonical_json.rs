//! Canonical receipt JSON without materializing complete arrays or nested values

use super::scratch::{Charge, Scratch};
use serde::{
    Deserializer, Serialize, Serializer,
    de::{self, MapAccess, SeqAccess, Visitor},
    ser::{SerializeMap, SerializeSeq},
};
use serde_json::value::RawValue;
use std::{borrow::Cow, fmt, io, marker::PhantomData};

// Match the default serde_json recursion boundary for previously accepted receipts
pub(super) const MAX_DEPTH: usize = 128;

pub(super) struct CanonicalJson<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) scratch: &'a Scratch,
}

impl Serialize for CanonicalJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let _workspace =
            parser_workspace(self.bytes, self.scratch).map_err(serde::ser::Error::custom)?;
        let raw: &RawValue =
            serde_json::from_slice(self.bytes).map_err(serde::ser::Error::custom)?;
        CanonicalValue {
            raw,
            depth: 0,
            scratch: self.scratch,
        }
        .serialize(serializer)
    }
}

struct CanonicalValue<'a> {
    raw: &'a RawValue,
    depth: usize,
    scratch: &'a Scratch,
}

impl Serialize for CanonicalValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.depth > MAX_DEPTH {
            return Err(serde::ser::Error::custom(
                "receipt nesting exceeds its limit",
            ));
        }
        match self.raw.get().as_bytes().first() {
            Some(b'{') => {
                let fields =
                    RawObject::parse(self.raw, self.scratch).map_err(serde::ser::Error::custom)?;
                let mut map = serializer.serialize_map(None)?;
                for (key, raw) in fields.unique() {
                    map.serialize_entry(
                        key,
                        &CanonicalValue {
                            raw,
                            depth: self.depth + 1,
                            scratch: self.scratch,
                        },
                    )?;
                }
                map.end()
            }
            Some(b'[') => {
                let seq = serializer.serialize_seq(None)?;
                let mut deserializer = serde_json::Deserializer::from_str(self.raw.get());
                let result = deserializer
                    .deserialize_seq(ArrayWriter {
                        output: seq,
                        depth: self.depth,
                        scratch: self.scratch,
                    })
                    .map_err(serde::ser::Error::custom)?;
                deserializer.end().map_err(serde::ser::Error::custom)?;
                Ok(result)
            }
            Some(_) => serialize_scalar(self.raw, self.scratch, serializer),
            None => Err(serde::ser::Error::custom("empty receipt JSON")),
        }
    }
}

// Scan nesting before allocating validation stacks or choosing receipt encoding
pub(super) fn nesting_depth(bytes: &[u8], limit: usize) -> Option<usize> {
    let mut depth = 0_usize;
    let mut maximum = 0_usize;
    let mut quoted = false;
    let mut escaped = false;
    for &byte in bytes {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'[' | b'{' => {
                    depth += 1;
                    if depth > limit {
                        return None;
                    }
                    maximum = maximum.max(depth);
                }
                b']' | b'}' => depth = depth.checked_sub(1)?,
                _ => {}
            }
        }
    }
    (!quoted && depth == 0).then_some(maximum)
}

// Bound the nested Serde validation stacks before parsing a borrowed receipt
pub(super) fn parser_workspace<'a>(bytes: &[u8], scratch: &'a Scratch) -> io::Result<Charge<'a>> {
    let maximum = nesting_depth(bytes, MAX_DEPTH + 1)
        .ok_or_else(|| io::Error::other("receipt nesting is invalid or exceeds its limit"))?;
    let maximum = u64::try_from(maximum).map_err(io::Error::other)?;
    // Several borrowed-array visitors can keep validation stacks alive at once
    let cost = maximum * maximum * 4 + (maximum + 1) * 256;
    scratch.claim(cost)
}

pub(super) fn serialize_scalar<S: Serializer>(
    raw: &RawValue,
    scratch: &Scratch,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let literal = raw.get();
    let bytes = literal.as_bytes();
    // RawValue has already validated JSON token boundaries, control characters
    // and UTF-8. Reparse only values requiring unescaping or numeric conversion
    match literal {
        "true" => return serializer.serialize_bool(true),
        "false" => return serializer.serialize_bool(false),
        "null" => return serializer.serialize_unit(),
        _ => {}
    }
    if let Some(text) = literal.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        && !text.contains('\\')
    {
        return serializer.serialize_str(text);
    }
    // Keep negative zero, floating point and out-of-range integer handling in Serde
    if bytes.first().is_some_and(u8::is_ascii_digit)
        && let Ok(value) = literal.parse::<u64>()
    {
        return serializer.serialize_u64(value);
    }
    if bytes
        .first()
        .is_some_and(|byte| *byte == b'-' || byte.is_ascii_digit())
    {
        // Number preserves Serde's configured numeric representation
        let value: serde_json::Number =
            serde_json::from_str(raw.get()).map_err(serde::ser::Error::custom)?;
        return value.serialize(serializer);
    }
    // Reserve for the parser buffer before decoding escaped strings
    let length = u64::try_from(bytes.len()).map_err(serde::ser::Error::custom)?;
    let cost = length
        .checked_mul(2)
        .and_then(|value| value.checked_add(256))
        .ok_or_else(|| serde::ser::Error::custom("receipt string size overflow"))?;
    let _charge = scratch
        .claim_field(cost)
        .map_err(serde::ser::Error::custom)?;
    let mut input = serde_json::Deserializer::from_str(literal);
    let output = input
        .deserialize_str(EscapedString { serializer })
        .map_err(serde::ser::Error::custom)?;
    input.end().map_err(serde::ser::Error::custom)?;
    Ok(output)
}

struct EscapedString<S> {
    serializer: S,
}

impl<S: Serializer> Visitor<'_> for EscapedString<S> {
    type Value = S::Ok;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.serializer.serialize_str(value).map_err(E::custom)
    }
}

// Plain keys can point into the validated receipt. Escaped keys still require
// decoding before ordering and duplicate resolution
#[derive(serde::Deserialize)]
struct Key<'a>(#[serde(borrow)] Cow<'a, str>);

pub(super) struct RawObject<'a> {
    fields: Vec<(Cow<'a, str>, &'a RawValue)>,
    // Fields are dropped before their accounting lease
    _charge: Charge<'a>,
}

impl<'a> RawObject<'a> {
    pub(super) fn parse(raw: &'a RawValue, scratch: &'a Scratch) -> io::Result<Self> {
        // Charge incrementally while serde_json scans direct entries once, avoiding O(D*N) pre-scans
        let mut charge = scratch.claim_field(256)?;
        let mut deserializer = serde_json::Deserializer::from_str(raw.get());
        let mut fields = deserializer
            .deserialize_map(ObjectVisitor {
                fields: Vec::new(),
                charge: &mut charge,
                marker: PhantomData,
            })
            .map_err(|error| scratch.error(error))?;
        deserializer.end().map_err(io::Error::other)?;
        // Stable sort followed by in-place compaction keeps the last occurrence of duplicate keys
        fields.sort_by(|left, right| left.0.cmp(&right.0));
        let mut write = 0_usize;
        for read in 0..fields.len() {
            let is_last_for_key = fields
                .get(read + 1)
                .is_none_or(|next| fields.get(read).is_some_and(|cur| next.0 != cur.0));
            if is_last_for_key {
                if write != read {
                    fields.swap(write, read);
                }
                write += 1;
            }
        }
        fields.truncate(write);
        Ok(Self {
            fields,
            _charge: charge,
        })
    }

    pub(super) const fn len(&self) -> usize {
        self.fields.len()
    }

    pub(super) fn unique(&self) -> impl Iterator<Item = (&str, &'a RawValue)> {
        self.fields
            .iter()
            .map(|(key, value)| (key.as_ref(), *value))
    }
}

struct ObjectVisitor<'a, 'c> {
    fields: Vec<(Cow<'a, str>, &'a RawValue)>,
    charge: &'c mut Charge<'a>,
    marker: PhantomData<&'a RawValue>,
}
impl<'de: 'a, 'a> Visitor<'de> for ObjectVisitor<'a, '_> {
    type Value = Vec<(Cow<'a, str>, &'a RawValue)>;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a receipt object")
    }
    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> Result<Self::Value, M::Error> {
        while let Some((Key(key), value)) = map.next_entry::<Key<'_>, &'de RawValue>()? {
            let entry_cost = u64::try_from(key.len())
                .ok()
                .and_then(|len| len.checked_mul(3))
                .and_then(|bytes| bytes.checked_add(128))
                .ok_or_else(|| de::Error::custom("receipt object size overflow"))?;
            self.charge.grow(entry_cost).map_err(de::Error::custom)?;
            self.fields.try_reserve(1).map_err(de::Error::custom)?;
            self.fields.push((key, value));
        }
        Ok(self.fields)
    }
}

struct ArrayWriter<'a, S> {
    output: S,
    depth: usize,
    scratch: &'a Scratch,
}
impl<'de, S: SerializeSeq> Visitor<'de> for ArrayWriter<'_, S> {
    type Value = S::Ok;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a receipt array")
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut array: A) -> Result<Self::Value, A::Error> {
        while let Some(raw) = array.next_element::<&'de RawValue>()? {
            self.output
                .serialize_element(&CanonicalValue {
                    raw,
                    depth: self.depth + 1,
                    scratch: self.scratch,
                })
                .map_err(de::Error::custom)?;
        }
        self.output.end().map_err(de::Error::custom)
    }
}

#[cfg(test)]
#[path = "../../../tests/evidence/published/canonical_json.rs"]
mod tests;
