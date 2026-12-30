//! Search indexed collection receipts and retained member contents, one capture at a time

mod ancestry;
mod catalog;
mod filters;
mod limitations;
pub(super) use catalog::{index, provenance, query};
pub(super) use limitations::{Limitations, unresolved};

use super::{
    collections::{MAX_LINE, MAX_LOG, read, valid_digest},
    tree::{MAX_CAPTURES, MAX_INDEX_BYTES},
};
use crate::{
    input::regular_no_follow,
    output::{BoundedWriter, write_json_line},
};
use l2_workbench::{artifact::zip::MAX_ZIP_ENTRY_EXPANDED_BYTES, sha256};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead, BufReader, Read, Seek, Write},
    path::Path,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn run(
    directory: &Path,
    query: Option<&str>,
    unresolved: bool,
    out: &mut impl Write,
) -> Result<bool> {
    // Many members can reference one large origin. Bound the emitted data as
    // well as the reads so a search cannot amplify it without limit
    let out = &mut BoundedWriter::named(
        out,
        usize::try_from(MAX_LOG).unwrap_or(usize::MAX),
        "collection search",
    );
    let filter = Filter {
        query: query.filter(|q| !q.is_empty()),
        unresolved,
    };
    for branch in walk(directory, |path, expected| filter.scan(path, expected, out))? {
        if filter.accepts(&branch) && filter.query.is_none_or(|q| branch.to_string().contains(q)) {
            write_json_line(&json!({"branch":branch}), out)?;
        }
    }
    Ok(true)
}

// Searches and index builders accept the same sealed directory layouts
pub(super) fn walk(
    directory: &Path,
    mut scan: impl FnMut(&Path, Option<&Value>) -> Result<()>,
) -> Result<Vec<Value>> {
    check_directory(directory)?;
    if directory.join("investigation.json").try_exists()? {
        let index = read(directory, "investigation.json", MAX_INDEX_BYTES)?;
        visit_index(&index, |name, capture| {
            scan(&directory.join(name), Some(capture))
        })
    } else {
        scan(directory, None)?;
        Ok(Vec::new())
    }
}

// Search, publication and extension all follow the same validated, ordered package names
pub(super) fn visit_index(
    bytes: &[u8],
    mut visit: impl FnMut(&str, &Value) -> Result<()>,
) -> Result<Vec<Value>> {
    let mut index: Value = serde_json::from_slice(bytes)?;
    let captures = index
        .get("captures")
        .and_then(Value::as_array)
        .ok_or("missing investigation captures")?;
    if index.get("format").and_then(Value::as_str) != Some("l2solver_investigation_v1")
        || index.get("capture_count").and_then(Value::as_u64)
            != Some(u64::try_from(captures.len())?)
        || captures.is_empty()
        || captures.len() > MAX_CAPTURES
    {
        return Err("invalid investigation capture count".into());
    }
    let mut seen = HashSet::new();
    for (ordinal, capture) in captures.iter().enumerate() {
        let hash = digest(capture, "sha256")?;
        let name = capture
            .get("directory")
            .and_then(Value::as_str)
            .ok_or("missing capture directory")?;
        // Never resolve a path supplied by an untrusted index
        if !seen.insert(hash) || name != if ordinal == 0 { "root" } else { hash } {
            return Err("invalid investigation capture directory".into());
        }
        visit(name, capture)?;
    }

    match index.get_mut("branches").map(Value::take) {
        Some(Value::Array(branches)) => Ok(branches),
        _ => Err("missing investigation branches".into()),
    }
}

fn check_directory(path: &Path) -> Result<()> {
    if !path.symlink_metadata()?.is_dir() {
        return Err(format!("expected collection directory '{}'", path.display()).into());
    }
    Ok(())
}

pub(super) fn digest<'a>(row: &'a Value, key: &str) -> Result<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|hash| valid_digest(hash))
        .ok_or_else(|| format!("invalid {key} digest in collection").into())
}

pub(super) fn source_digest(report: &Value) -> Result<&str> {
    report
        .pointer("/source/source_id")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("sha256:"))
        .filter(|hash| valid_digest(hash))
        .ok_or_else(|| "invalid source digest".into())
}

pub(super) fn artifact_extension(row: &Value) -> Option<&'static str> {
    match (catalog::text(row, "stage")?, catalog::text(row, "status")?) {
        ("zip", "completed") => Some("zip"),
        ("zip", "blocked") => Some("body"),
        _ => member_extension(row),
    }
}

pub(super) fn member_extension(row: &Value) -> Option<&'static str> {
    match (catalog::text(row, "stage")?, catalog::text(row, "status")?) {
        ("zip_member", "completed") => Some("bin"),
        ("download", "completed") => Some("download"),
        _ => None,
    }
}

// Check the receipt stream against the report before using it for joins
// or queries. Keep the same file open across both passes and bound each line
pub(super) fn visit(
    directory: &Path,
    expected: Option<&Value>,
    mut inspect: impl FnMut(&str, Value) -> Result<()>,
) -> Result<Value> {
    check_directory(directory)?;
    let report: Value = serde_json::from_slice(&read(directory, "report.json", 64 << 10)?)?;
    let source = source_digest(&report)?;
    if let Some(capture) = expected
        && (digest(capture, "sha256")? != source
            || digest(capture, "receipts_sha256")? != digest(&report, "receipts_sha256")?)
    {
        return Err("collection report differs from investigation".into());
    }
    if report.get("format").and_then(Value::as_str) != Some("l2solver_collections_v1") {
        return Err("unexpected collection format or source".into());
    }
    let mut file = regular_no_follow(&directory.join("receipts.jsonl"))?;
    let (length, hash) = crate::input::hash_reader(
        &mut file,
        MAX_LOG,
        || io::Error::other("collection log exceeds work limit"),
        || Ok(()),
    )?;
    if digest(&report, "receipts_sha256")? != hash {
        return Err("collection receipts differ from report".into());
    }
    file.rewind()?;
    let mut input = BufReader::new(file.take(length + 1));
    let mut line = Vec::new();
    let mut scanned = Sha256::new();
    let mut count = 0u64;
    loop {
        line.clear();
        let n = (&mut input)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if u64::try_from(n)? > MAX_LINE || line.last() != Some(&b'\n') {
            return Err("oversized or unterminated collection receipt".into());
        }
        inspect(source, serde_json::from_slice(&line)?)?;
        scanned.update(&line);
        count += 1;
    }
    if report.get("receipt_count").and_then(Value::as_u64) != Some(count)
        || l2_core::hex::encode_hex(&scanned.finalize()) != hash
    {
        return Err("collection log changed during search".into());
    }
    Ok(report)
}

struct Filter<'a> {
    query: Option<&'a str>,
    unresolved: bool,
}

impl Filter<'_> {
    fn accepts(&self, row: &Value) -> bool {
        !self.unresolved
            || limitations::include(
                catalog::text(row, "stage").unwrap_or("branch"),
                catalog::text(row, "status").unwrap_or_default(),
            )
    }

    fn scan(&self, directory: &Path, expected: Option<&Value>, out: &mut impl Write) -> Result<()> {
        let mut members = Members::default();
        let mut archive = None;
        let report = visit(directory, expected, |source, row| {
            let stage = row.get("stage").and_then(Value::as_str);
            let detail = row.get("detail").unwrap_or(&row);
            // Member receipts directly follow their ZIP. Retain its origin even when
            // only a member matches, without repeating the full block list per hit
            if stage == Some("zip") {
                let hash = digest(detail, "sha256")?;
                archive = Some((hash.to_owned(), origin(detail)));
            } else if stage != Some("zip_member") {
                archive = None;
            }
            if !self.accepts(&row) {
                return Ok(());
            }
            let name = member_name(detail)?;
            let mut offset = None;
            if let Some(query) = self.query {
                if let Some(ext) = member_extension(&row) {
                    offset = members.find(directory, &row, ext, query)?;
                }
                if offset.is_none()
                    && !name.as_ref().is_some_and(|n| n.contains(query))
                    && !row.to_string().contains(query)
                {
                    return Ok(());
                }
            } else if !self.unresolved
                && !matches!(stage, Some("zip" | "zip_member" | "http_body" | "download"))
                && !matches!(
                    row.get("status").and_then(Value::as_str),
                    Some("blocked" | "inconclusive")
                )
            {
                return Ok(());
            }
            let origin = archive
                .as_ref()
                .filter(|(hash, _)| detail.get("archive").and_then(Value::as_str) == Some(hash))
                .map(|(_, origin)| origin);
            // Emit the receipt with its archive and ordinal. A content hit reports
            // the first byte offset without copying sensitive member bytes into stdout
            write_json_line(
                &json!({"capture_sha256":source,"member_name":name,
                "content_offset":offset,"archive_origin":origin,"receipt":row}),
                out,
            )?;
            Ok(())
        })?;
        // Transport exclusions precede flow reconstruction and have no individual receipt
        if report
            .pointer("/source/unsupported_transport_packets")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0)
        {
            let summary = json!({"source":report.get("source"), "status":"excluded", "reason":"unsupported_transport_packets"});
            if self
                .query
                .is_none_or(|query| summary.to_string().contains(query))
            {
                write_json_line(&summary, out)?;
            }
        }
        Ok(())
    }
}

fn member_name(detail: &Value) -> Result<Option<String>> {
    Ok(detail
        .get("name_bytes")
        .map(<Vec<u8> as serde::Deserialize>::deserialize)
        .transpose()?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
}

fn origin(detail: &Value) -> Value {
    let Some(source) = detail.get("source") else {
        return Value::Null;
    };
    let mut fields = source.clone();
    if let Some(object) = fields.get_mut("object").and_then(Value::as_object_mut) {
        object.remove("blocks");
    }
    fields
}

#[derive(Default)]
struct Members {
    hits: HashMap<String, Option<usize>>,
    bytes: u64,
}

impl Members {
    fn find(
        &mut self,
        directory: &Path,
        row: &Value,
        ext: &str,
        query: &str,
    ) -> Result<Option<usize>> {
        let hash = digest(row, "sha256")?;
        // Shared member bytes are checked once. Each observation keeps its own origin
        if let Some(hit) = self.hits.get(hash) {
            return Ok(*hit);
        }
        let bytes = member_bytes(directory, row, hash, ext, self.hits.len(), &mut self.bytes)?;
        // A literal UTF-8 query cannot cross an invalid byte in a binary member
        let mut base = 0;
        let hit = bytes.utf8_chunks().find_map(|chunk| {
            let found = chunk.valid().find(query).map(|offset| base + offset);
            base += chunk.valid().len() + chunk.invalid().len();
            found
        });

        self.hits.insert(hash.to_owned(), hit);
        Ok(hit)
    }
}

fn member_bytes(
    directory: &Path,
    row: &Value,
    hash: &str,
    ext: &str,
    count: usize,
    total: &mut u64,
) -> Result<Vec<u8>> {
    let length = row
        .get("length")
        .and_then(Value::as_u64)
        .ok_or("missing member length")?;
    if length > u64::try_from(MAX_ZIP_ENTRY_EXPANDED_BYTES)?
        || count >= 65_536
        || *total + length > 2 << 30
    {
        return Err("member search exceeds collection limits".into());
    }
    let bytes = read(directory, &format!("{hash}.{ext}"), length)?;
    if u64::try_from(bytes.len())? != length || sha256(&bytes) != hash {
        return Err(format!("collection member {hash} differs from receipt").into());
    }
    *total += length;
    Ok(bytes)
}

#[cfg(test)]
#[path = "../../tests/investigation/collection_search.rs"]
mod tests;
