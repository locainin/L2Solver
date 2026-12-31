//! Canonical receipt JSON without materializing complete arrays or nested values

#[cfg(test)]
use super::scratch::Charge;
use super::scratch::Scratch;
use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
#[cfg(test)]
use std::{borrow::Cow, io};

// Match the default serde_json recursion boundary for previously accepted receipts
pub(super) const MAX_DEPTH: usize = 128;

pub(super) struct CanonicalJson<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) scratch: &'a Scratch,
}

impl Serialize for CanonicalJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut arena = super::arena_json::JsonArena::new();
        arena
            .parse(self.bytes, self.scratch)
            .map_err(serde::ser::Error::custom)?;
        let mut out = Vec::new();
        out.try_reserve(self.bytes.len())
            .map_err(serde::ser::Error::custom)?;
        arena
            .write_canonical(self.bytes, &mut out)
            .map_err(serde::ser::Error::custom)?;
        let text = std::str::from_utf8(&out).map_err(serde::ser::Error::custom)?;
        let raw = RawValue::from_string(text.to_owned()).map_err(serde::ser::Error::custom)?;
        raw.serialize(serializer)
    }
}

// Scan nesting before allocating validation stacks or choosing receipt encoding
#[cfg(test)]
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
#[cfg(test)]
pub(super) fn parser_workspace<'a>(bytes: &[u8], scratch: &'a Scratch) -> io::Result<Charge<'a>> {
    let maximum = nesting_depth(bytes, MAX_DEPTH + 1)
        .ok_or_else(|| io::Error::other("receipt nesting is invalid or exceeds its limit"))?;
    let maximum = u64::try_from(maximum).map_err(io::Error::other)?;
    // Keep the original parser admission bound independent of traversal strategy
    let cost = maximum * maximum * 4 + (maximum + 1) * 256;
    scratch.claim(cost)
}

// Only Serde-validated roots and complete substrings of them can enter this view.
// Splitting at top-level commas avoids asking Serde to validate every descendant
// again at each level of the canonical, schema collection and encoding passes
#[cfg(test)]
#[derive(Clone, Copy)]
pub(super) struct Json<'a>(&'a str);

#[cfg(test)]
impl<'a> Json<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> serde_json::Result<Self> {
        serde_json::from_slice::<&RawValue>(bytes).map(|raw| Self(raw.get()))
    }

    pub(super) fn items(self) -> impl Iterator<Item = Self> {
        // The caller matched an opening bracket or brace on a validated value
        let mut rest = self
            .0
            .get(1..self.0.len().saturating_sub(1))
            .unwrap_or_default()
            .trim_ascii();
        std::iter::from_fn(move || {
            if rest.is_empty() {
                return None;
            }
            let mut depth = 0_usize;
            let mut quoted = false;
            let mut escaped = false;
            for (i, byte) in rest.bytes().enumerate() {
                if escaped {
                    escaped = false;
                    continue;
                }
                match byte {
                    b'\\' if quoted => escaped = true,
                    b'"' => quoted = !quoted,
                    b'[' | b'{' if !quoted => depth += 1,
                    b']' | b'}' if !quoted => depth -= 1,
                    b',' if !quoted && depth == 0 => {
                        let (item, tail) = rest.split_at(i);
                        rest = tail.strip_prefix(',')?.trim_ascii_start();
                        return Some(Self(item.trim_ascii_end()));
                    }
                    _ => {}
                }
            }
            Some(Self(std::mem::take(&mut rest)))
        })
    }

    fn field(self) -> io::Result<(Cow<'a, str>, Self)> {
        let invalid = || io::Error::other("invalid receipt field");
        let text = self.0.strip_prefix('"').ok_or_else(invalid)?;
        let end = text.find(['"', '\\']).ok_or_else(invalid)?;
        let (name, tail) = text.split_at(end);
        let (key, tail) = if let Some(tail) = tail.strip_prefix('"') {
            (Cow::Borrowed(name), tail)
        } else {
            // Let Serde handle escaped names, including surrogate pairs and
            // alternate spellings of duplicate keys, before sorting
            let mut stream = serde_json::Deserializer::from_str(self.0).into_iter::<String>();
            let key = stream
                .next()
                .ok_or_else(invalid)?
                .map_err(io::Error::other)?;
            (
                Cow::Owned(key),
                self.0.get(stream.byte_offset()..).ok_or_else(invalid)?,
            )
        };
        let value = tail
            .trim_ascii_start()
            .strip_prefix(':')
            .ok_or_else(invalid)?;
        Ok((key, Self(value.trim_ascii_start())))
    }
}

#[cfg(test)]
pub(super) struct RawObject<'a> {
    fields: Vec<(Cow<'a, str>, Json<'a>)>,
    // Fields are dropped before their accounting lease
    _charge: Charge<'a>,
}

#[cfg(test)]
impl<'a> RawObject<'a> {
    pub(super) fn parse(raw: Json<'a>, scratch: &'a Scratch) -> io::Result<Self> {
        let mut charge = scratch.claim_field(256)?;
        let mut fields = Vec::new();
        for item in raw.items() {
            let (key, value) = item.field()?;
            let entry_cost = u64::try_from(key.len())
                .ok()
                .and_then(|len| len.checked_mul(3))
                .and_then(|bytes| bytes.checked_add(128))
                .ok_or_else(|| io::Error::other("receipt object size overflow"))?;
            charge.grow(entry_cost)?;
            fields.try_reserve(1).map_err(io::Error::other)?;
            fields.push((key, value));
        }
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

    pub(super) fn unique(&self) -> impl Iterator<Item = (&str, Json<'a>)> {
        self.fields
            .iter()
            .map(|(key, value)| (key.as_ref(), *value))
    }
}

#[cfg(test)]
#[path = "../../../tests/evidence/published/canonical_json.rs"]
mod tests;
