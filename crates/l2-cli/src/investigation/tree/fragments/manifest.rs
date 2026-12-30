//! Resolve one explicit or unambiguous manifest vocabulary before interpreting fields

use super::{Part, collections};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

// Guess field roles only when each role has exactly one plausible key
fn unique(meta: &Map<String, Value>, names: &[&'static str]) -> Option<&'static str> {
    let mut matches = names
        .iter()
        .copied()
        .filter(|name| meta.contains_key(*name));
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn fields<'a>(meta: &Map<String, Value>, keys: Option<[&'a str; 4]>) -> Option<[&'a str; 4]> {
    if let Some(keys) = keys {
        return keys
            .iter()
            .all(|key| meta.contains_key(*key))
            .then_some(keys);
    }
    Some([
        unique(
            meta,
            &[
                "sha256",
                "whole_sha256",
                "capture_sha256",
                "file_sha256",
                "whole",
            ],
        )?,
        unique(
            meta,
            &["part_sha256", "chunk_sha256", "fragment_sha256", "chunk"],
        )?,
        unique(meta, &["offset", "start", "byte_offset"])?,
        unique(
            meta,
            &["length", "total_length", "total_bytes", "total", "size"],
        )?,
    ])
}

pub(super) fn parse(
    bytes: &[u8],
    keys: Option<[&str; 4]>,
    mut part: Part,
    members: &BTreeSet<(String, u64)>,
) -> Option<(String, Part)> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let Value::Object(meta) = serde_json::from_slice(bytes).ok()? else {
        return None;
    };
    let [whole, chunk, start, total] = fields(&meta, keys)?;
    let hash = |key: &str| {
        meta.get(key)
            .and_then(Value::as_str)
            .filter(|s| collections::valid_digest(s))
            .unwrap_or_default()
            .to_owned()
    };
    let offset = |key: &str| {
        meta.get(key)
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX)
    };
    // Retain the manifest ordinal for reproducible joins, including duplicates
    part.fields = Some([whole, chunk, start, total].map(str::to_owned));
    part.manifest = Some(std::mem::replace(&mut part.digest, hash(chunk)));
    part.present = members
        .range((part.digest.clone(), 0)..)
        .next()
        .is_some_and(|(h, _)| h == &part.digest);
    part.start = offset(start);
    part.total = offset(total);
    Some((hash(whole), part))
}
