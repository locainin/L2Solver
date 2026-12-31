//! Write one Case using bounded shared strings and compact graph references

use super::super::{Case, DiskGraph, EvidenceStatus, Node, RetainedEdge, SourceRange, record::RecordRef};
use super::view::View;
use super::{
    PublishedCaseUsage,
    blob_stream::write_blobs,
    canonical::{BlobRecords, HASH_DOMAIN, Metadata, PLACEHOLDER, Pass},
    format::{HeaderRef, MAX_DICTIONARY_BYTES, MAX_STRINGS, VERSION},
    runs::next_run,
    scratch::Scratch,
};
use crate::{
    job::MemoryBudget,
    serialization::{BoundedWriter, Sha256Writer},
};
use serde::{
    Serialize,
    ser::{SerializeSeq, SerializeTuple},
};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
};

/// Write one normalized, independently complete Case and return its canonical identity
///
/// The selected ordinal is one-based and includes Cases omitted by the storage budget
/// The caller must keep or discard the entire stream as one unit
/// A supplied budget must be shared with the enclosing recovery job
/// A memory rejection remains available through `io::Error::get_ref`
///
/// # Errors
/// Returns an error for an invalid ordinal, invalid receipt JSON, or a failed write
pub fn write_published_case<W: Write>(
    case: &Case,
    scope: &Value,
    ordinal: u64,
    writer: W,
    budget: Option<&MemoryBudget>,
) -> io::Result<PublishedCaseUsage> {
    publish(View::Memory(case), None, scope, ordinal, writer, budget, 8)
}

/// Write one normalized Case without spawning inner worker threads (for callers already parallelizing across Cases)
///
/// # Errors
/// Returns an error for an invalid ordinal, invalid receipt JSON, or a failed write
pub fn write_published_case_single_threaded<W: Write>(
    case: &Case,
    scope: &Value,
    ordinal: u64,
    writer: W,
    budget: Option<&MemoryBudget>,
) -> io::Result<PublishedCaseUsage> {
    publish(View::Memory(case), None, scope, ordinal, writer, budget, 1)
}

impl DiskGraph {
    /// Verify and publish one pinned graph with the same identity as an in-memory Case
    ///
    /// # Errors
    /// Returns an error for damaged evidence, an oversized reference table,
    /// invalid receipt JSON, insufficient working memory or a write failure
    pub fn write_published_case(
        &self,
        scope: &Value,
        ordinal: u64,
        writer: impl Write,
        budget: Option<&MemoryBudget>,
    ) -> io::Result<PublishedCaseUsage> {
        // Cover the SQLite cache, one decoded page and the conversion buffers
        let workspace = Scratch::new(budget)?;
        workspace.grow(4 * 1024 * 1024)?;
        self.verified_snapshot(|limit| {
            publish(View::Disk(self), limit, scope, ordinal, writer, budget, 1)
        })
    }
}

fn publish(
    case: View<'_>,
    blob_limit: Option<usize>,
    scope: &Value,
    ordinal: u64,
    writer: impl Write,
    budget: Option<&MemoryBudget>,
    max_workers: usize,
) -> io::Result<PublishedCaseUsage> {
    if ordinal == 0 {
        return Err(io::Error::other("evidence ordinal must be one-based"));
    }
    // In single-threaded multi-Case worker mode, retain a small reusable lease across blobs
    // to avoid thrashing the shared MemoryBudget mutex
    let scratch = if max_workers == 1
        && budget.and_then(|b| b.snapshot().ok()).is_some_and(|s| {
            s.limit_bytes.saturating_sub(s.used_bytes) >= 32 * 1024 * 1024
        }) {
        Scratch::with_reusable_cap(budget, 2 * 1024 * 1024)?
    } else {
        Scratch::new(budget)?
    };
    let (counts, metadata) = case.header(blob_limit)?;
    let blobs = BlobRecords::new(case, counts.blobs, &scratch)?;
    let mut hash = Sha256Writer::new();
    // The ordinal preserves identity when equal Cases are selected more than once
    hash.update(HASH_DOMAIN);
    hash.update(ordinal.to_be_bytes());
    let mut collected = DictionaryCollector::default();
    // Stream the canonical record into the digest while gathering dictionary candidates
    {
        let mut buffer = io::BufWriter::with_capacity(64 * 1024, &mut hash);
        write_canonical_identity(
            &mut buffer,
            case,
            scope,
            &metadata,
            &blobs,
            budget,
            max_workers,
            &mut collected,
        )
        .map_err(|error| scratch.error(error))?;
        buffer.flush()?;
    }
    let case_id = format!("case-{}", hash.finalize_hex());

    let dictionary = collected.finish(case, &scratch)?;
    let mut output = BoundedWriter::new(writer, u64::MAX);
    let header = HeaderRef {
        version: VERSION,
        case_id: &case_id,
        ordinal,
        scope,
        metadata: &metadata,
        strings: &dictionary.values,
        counts,
    };
    write_graph(
        &mut output,
        case,
        &blobs,
        budget,
        max_workers,
        &header,
        &dictionary,
    )
    .map_err(|error| scratch.error(error))?;
    scratch.flush_reusable()?;
    scratch.check()?;
    Ok(PublishedCaseUsage {
        case_id,
        encoded_bytes: output.written(),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "Streams canonical record sections into the identity digest while collecting dictionary strings"
)]
fn write_canonical_identity<W: Write>(
    out: &mut W,
    case: View<'_>,
    scope: &Value,
    metadata: &Metadata,
    blobs: &BlobRecords<'_>,
    budget: Option<&MemoryBudget>,
    max_workers: usize,
    collected: &mut DictionaryCollector,
) -> io::Result<()> {
    out.write_all(b"{\"case_id\":")?;
    serde_json::to_writer(&mut *out, PLACEHOLDER).map_err(io::Error::other)?;
    out.write_all(b",\"scope\":")?;
    serde_json::to_writer(&mut *out, scope).map_err(io::Error::other)?;
    out.write_all(b",\"metadata\":")?;
    serde_json::to_writer(&mut *out, metadata).map_err(io::Error::other)?;
    out.write_all(b",\"sources\":[")?;
    let mut first = true;
    for page in case.sources() {
        for source in page?.iter() {
            if !first {
                out.write_all(b",")?;
            }
            first = false;
            serde_json::to_writer(&mut *out, source).map_err(io::Error::other)?;
        }
    }
    out.write_all(b"],\"blobs\":[")?;
    write_blobs(blobs, Pass::Identity, budget, max_workers, out)?;
    out.write_all(b"],\"nodes\":[")?;
    first = true;
    for page in case.nodes() {
        for node in page?.iter() {
            if !first {
                out.write_all(b",")?;
            }
            first = false;
            collected.observe_node(node);
            write_logical_node(&mut *out, node, &blobs.index)?;
        }
    }
    out.write_all(b"],\"edges\":[")?;
    first = true;
    let mut edge_buf = Vec::with_capacity(512);
    for page in case.edges() {
        for edge in page?.iter() {
            edge_buf.clear();
            if !first {
                edge_buf.push(b',');
            }
            first = false;
            collected.observe_edge(&edge.relation, &edge.reason);
            format_canonical_edge(edge, &mut edge_buf)?;
            out.write_all(&edge_buf)?;
        }
    }
    out.write_all(b"],\"limitations\":[")?;
    first = true;
    for page in case.limitations() {
        for limitation in page?.iter() {
            if !first {
                out.write_all(b",")?;
            }
            first = false;
            serde_json::to_writer(&mut *out, limitation).map_err(io::Error::other)?;
        }
    }
    out.write_all(b"]}\n")
}

#[derive(Serialize)]
struct LogicalNodeRef<'a> {
    id: u64,
    kind: &'a str,
    blob: Option<&'a str>,
    ranges: &'a [SourceRange],
    details: &'a Value,
}

fn write_logical_node<W: Write>(
    out: &mut W,
    node: &Node,
    index: &super::blob_index::BlobIndex,
) -> io::Result<()> {
    if let Some(report) = index.report(node.blob.as_deref())? {
        if !super::receipts::eligible(&node.kind) || !node.ranges.is_empty() {
            return Err(super::receipts::invalid());
        }
        let logical = LogicalNodeRef {
            id: node.id,
            kind: &node.kind,
            blob: Some(&report.id),
            ranges: &node.ranges,
            details: &node.details,
        };
        serde_json::to_writer(out, &logical).map_err(io::Error::other)
    } else {
        serde_json::to_writer(out, node).map_err(io::Error::other)
    }
}

#[derive(Default)]
struct StringBucket {
    seen: HashSet<String>,
    values: Vec<String>,
    bytes: usize,
    overflowed: bool,
}

impl StringBucket {
    fn push(&mut self, value: &str, max_strings: usize, max_bytes: usize) {
        if self.overflowed || self.seen.contains(value) {
            return;
        }
        let Some(next_bytes) = self.bytes.checked_add(value.len()) else {
            self.overflowed = true;
            return;
        };
        if self.values.len() >= max_strings || next_bytes > max_bytes {
            self.overflowed = true;
            return;
        }
        let owned = value.to_owned();
        self.seen.insert(owned.clone());
        self.values.push(owned);
        self.bytes = next_bytes;
    }
}

#[derive(Default)]
struct DictionaryCollector {
    kinds: StringBucket,
    edges: StringBucket,
    details: StringBucket,
}

impl DictionaryCollector {
    fn observe_node(&mut self, node: &Node) {
        self.kinds
            .push(&node.kind, MAX_STRINGS, MAX_DICTIONARY_BYTES);
        if let Value::Object(fields) = &node.details {
            // Allow modest headroom so strings shared with kinds/edges cannot truncate details early
            let max_s = MAX_STRINGS + 256;
            let max_b = MAX_DICTIONARY_BYTES + 64 * 1024;
            for (key, value) in fields {
                if !self.kinds.seen.contains(key.as_str()) {
                    self.details.push(key, max_s, max_b);
                }
                if let Value::String(text) = value
                    && !(text.starts_with("sha256:")
                        || text.len() == 64
                            && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
                    && !self.kinds.seen.contains(text.as_str())
                {
                    self.details.push(text, max_s, max_b);
                }
            }
        }
    }

    fn observe_edge(&mut self, relation: &str, reason: &str) {
        let max_s = MAX_STRINGS + 256;
        let max_b = MAX_DICTIONARY_BYTES + 64 * 1024;
        if !self.kinds.seen.contains(relation) {
            self.edges.push(relation, max_s, max_b);
        }
        if !self.kinds.seen.contains(reason) {
            self.edges.push(reason, max_s, max_b);
        }
    }

    fn finish(self, case: View<'_>, scratch: &Scratch) -> io::Result<Dictionary> {
        let mut dictionary = Dictionary::default();
        for text in &self.kinds.values {
            dictionary.add(text, scratch)?;
        }
        if self.edges.overflowed {
            for page in case.edges() {
                for edge in page?.iter() {
                    dictionary.add(&edge.relation, scratch)?;
                    dictionary.add(&edge.reason, scratch)?;
                }
            }
        } else {
            for text in &self.edges.values {
                dictionary.add(text, scratch)?;
            }
        }
        if self.details.overflowed {
            for page in case.nodes() {
                for node in page?.iter() {
                    if let Value::Object(fields) = &node.details {
                        for (key, value) in fields {
                            dictionary.add(key, scratch)?;
                            if let Value::String(text) = value
                                && !(text.starts_with("sha256:")
                                    || text.len() == 64
                                        && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
                            {
                                dictionary.add(text, scratch)?;
                            }
                        }
                    }
                }
            }
        } else {
            for text in &self.details.values {
                dictionary.add(text, scratch)?;
            }
        }
        Ok(dictionary)
    }
}

fn write_graph<W: Write>(
    output: &mut BoundedWriter<W>,
    case: View<'_>,
    blobs: &BlobRecords<'_>,
    budget: Option<&MemoryBudget>,
    max_workers: usize,
    header: &HeaderRef<'_>,
    dictionary: &Dictionary,
) -> io::Result<()> {
    write_record(output, "header", header)?;
    for page in case.sources() {
        for source in page?.iter() {
            write_record(output, "source", source)?;
        }
    }
    write_blobs(blobs, Pass::Output, budget, max_workers, output)?;
    for page in case.nodes() {
        for node in page?.iter() {
            let ranges = Ranges {
                values: &node.ranges,
                case,
            };
            let blob = node
                .blob
                .as_deref()
                .map(|id| case.blob_position(id))
                .transpose()?;
            let report = blobs.index.report(node.blob.as_deref())?;
            let logical_id = report
                .as_deref()
                .map(|entry| entry.id.as_str())
                .or(node.blob.as_deref());
            let record = (
                node.id,
                dictionary.reference(&node.kind),
                blob,
                ranges,
                DetailsRef::new(&node.details, dictionary, logical_id),
            );
            write_record(output, "node", &record)?;
        }
    }
    let mut edge_buf = Vec::with_capacity(256);
    for page in case.edges() {
        let page = page?;
        let mut edges = page.as_ref();
        while let Some((edge, rest)) = edges.split_first() {
            edge_buf.clear();
            // Encode only consecutive identical descriptions and keep every edge position
            if let Some(run) = next_run(edges) {
                format_published_edge_run(edge, &run, dictionary, &mut edge_buf)?;
                output.write_all(&edge_buf)?;
                edges = edges
                    .get(run.length..)
                    .ok_or_else(|| io::Error::other("invalid evidence edge run"))?;
                continue;
            }
            format_published_edge(edge, dictionary, &mut edge_buf)?;
            output.write_all(&edge_buf)?;
            edges = rest;
        }
    }
    for page in case.limitations() {
        for limitation in page?.iter() {
            write_record(output, "limitation", limitation)?;
        }
    }
    output.write_all(b"{\"record\":\"end\"}\n")?;
    Ok(())
}

fn write_record<W: Write, T: Serialize + ?Sized>(
    output: &mut W,
    record: &'static str,
    value: &T,
) -> io::Result<()> {
    serde_json::to_writer(&mut *output, &RecordRef { record, value }).map_err(io::Error::other)?;
    output.write_all(b"\n")
}

const fn status_json(status: EvidenceStatus) -> &'static [u8] {
    match status {
        EvidenceStatus::Observed => b"\"observed\"",
        EvidenceStatus::Hypothesis => b"\"hypothesis\"",
        EvidenceStatus::ConstraintSatisfied => b"\"constraint_satisfied\"",
        EvidenceStatus::ConstraintFailed => b"\"constraint_failed\"",
        EvidenceStatus::Unresolved => b"\"unresolved\"",
    }
}

fn push_u64(value: u64, out: &mut Vec<u8>) {
    let mut buf = [0_u8; 20];
    let mut n = value;
    let mut pos = buf.len();
    loop {
        pos -= 1;
        if let Some(slot) = buf.get_mut(pos) {
            let [digit, ..] = (n % 10).to_le_bytes();
            *slot = b'0' + digit;
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Some(digits) = buf.get(pos..) {
        out.extend_from_slice(digits);
    }
}

fn push_i8(value: i8, out: &mut Vec<u8>) {
    match value {
        -1 => out.extend_from_slice(b"-1"),
        0 => out.push(b'0'),
        1 => out.push(b'1'),
        _ => {
            if value < 0 {
                out.push(b'-');
            }
            push_u64(u64::from(value.unsigned_abs()), out);
        }
    }
}

fn push_json_str(value: &str, out: &mut Vec<u8>) -> io::Result<()> {
    if value
        .bytes()
        .all(|b| b >= 0x20 && b != b'"' && b != b'\\')
    {
        out.push(b'"');
        out.extend_from_slice(value.as_bytes());
        out.push(b'"');
        return Ok(());
    }
    serde_json::to_writer(out, value).map_err(io::Error::other)
}

fn push_text_ref(dictionary: &Dictionary, value: &str, out: &mut Vec<u8>) -> io::Result<()> {
    if let Some(&idx) = dictionary.indexes.get(value) {
        push_u64(idx as u64, out);
        return Ok(());
    }
    push_json_str(value, out)
}

fn format_canonical_edge(edge: &RetainedEdge, out: &mut Vec<u8>) -> io::Result<()> {
    out.extend_from_slice(b"{\"from\":");
    push_u64(edge.from, out);
    out.extend_from_slice(b",\"to\":");
    push_u64(edge.to, out);
    out.extend_from_slice(b",\"relation\":");
    push_json_str(&edge.relation, out)?;
    out.extend_from_slice(b",\"status\":");
    out.extend_from_slice(status_json(edge.status));
    out.extend_from_slice(b",\"reason\":");
    push_json_str(&edge.reason, out)?;
    out.push(b'}');
    Ok(())
}

fn format_published_edge(
    edge: &RetainedEdge,
    dictionary: &Dictionary,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    out.extend_from_slice(b"{\"record\":\"edge\",\"value\":[");
    push_u64(edge.from, out);
    out.push(b',');
    push_u64(edge.to, out);
    out.push(b',');
    push_text_ref(dictionary, &edge.relation, out)?;
    out.push(b',');
    out.extend_from_slice(status_json(edge.status));
    out.push(b',');
    push_text_ref(dictionary, &edge.reason, out)?;
    out.extend_from_slice(b"]}\n");
    Ok(())
}

fn format_published_edge_run(
    edge: &RetainedEdge,
    run: &super::runs::Run,
    dictionary: &Dictionary,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    out.extend_from_slice(b"{\"record\":\"edge_run\",\"value\":[");
    push_u64(edge.from, out);
    out.push(b',');
    push_u64(edge.to, out);
    out.push(b',');
    push_i8(run.from_step, out);
    out.push(b',');
    push_i8(run.to_step, out);
    out.push(b',');
    push_u64(run.length as u64, out);
    out.push(b',');
    push_text_ref(dictionary, &edge.relation, out)?;
    out.push(b',');
    out.extend_from_slice(status_json(edge.status));
    out.push(b',');
    push_text_ref(dictionary, &edge.reason, out)?;
    out.extend_from_slice(b"]}\n");
    Ok(())
}

#[derive(Default)]
struct Dictionary {
    indexes: HashMap<String, usize>,
    values: Vec<String>,
    bytes: usize,
}

impl Dictionary {
    fn add(&mut self, value: &str, scratch: &Scratch) -> io::Result<()> {
        if self.indexes.contains_key(value) || self.values.len() == MAX_STRINGS {
            return Ok(());
        }
        let Some(next) = self.bytes.checked_add(value.len()) else {
            return Ok(());
        };
        if next > MAX_DICTIONARY_BYTES {
            return Ok(());
        }
        // Budget pressure fails the Case so retention cannot depend on worker timing
        scratch.grow(256 + 2 * value.len() as u64)?;
        self.indexes.try_reserve(1).map_err(io::Error::other)?;
        self.values.try_reserve(1).map_err(io::Error::other)?;
        self.indexes.insert(value.to_owned(), self.values.len());
        self.values.push(value.to_owned());
        self.bytes = next;
        Ok(())
    }

    fn reference<'a>(&self, value: &'a str) -> TextRef<'a> {
        self.indexes
            .get(value)
            .copied()
            .map_or(TextRef::Inline(value), TextRef::Index)
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum TextRef<'a> {
    Index(usize),
    Inline(&'a str),
}

enum DetailsRef<'a> {
    Object(DetailEntries<'a>),
    Value(&'a Value),
}

impl Serialize for DetailsRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_tuple(2)?;
        match self {
            Self::Object(fields) => {
                sequence.serialize_element(&0_u8)?;
                sequence.serialize_element(fields)?;
            }
            Self::Value(value) => {
                sequence.serialize_element(&1_u8)?;
                sequence.serialize_element(value)?;
            }
        }
        sequence.end()
    }
}

impl<'a> DetailsRef<'a> {
    fn new(value: &'a Value, dictionary: &'a Dictionary, blob: Option<&'a str>) -> Self {
        match value {
            Value::Object(fields) => Self::Object(DetailEntries {
                fields,
                dictionary,
                digest: blob.and_then(|id| id.strip_prefix("sha256:")),
            }),
            _ => Self::Value(value),
        }
    }
}

struct DetailEntries<'a> {
    fields: &'a serde_json::Map<String, Value>,
    dictionary: &'a Dictionary,
    digest: Option<&'a str>,
}

impl Serialize for DetailEntries<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.fields.len()))?;
        for (key, value) in self.fields {
            let key = self.dictionary.reference(key);
            match value {
                Value::String(text) if self.digest == Some(text.as_str()) => {
                    sequence.serialize_element(&(key, 2_u8, Option::<u8>::None))?;
                }
                Value::String(text) => {
                    sequence.serialize_element(&(key, 0_u8, self.dictionary.reference(text)))?;
                }
                _ => sequence.serialize_element(&(key, 1_u8, value))?,
            }
        }
        sequence.end()
    }
}

struct Ranges<'a> {
    values: &'a [SourceRange],
    case: View<'a>,
}

impl Serialize for Ranges<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.values.len()))?;
        for range in self.values {
            let index = self
                .case
                .source_position(&range.source)
                .map_err(serde::ser::Error::custom)?;
            sequence.serialize_element(&(index, range.packet, range.offset, range.length))?;
        }
        sequence.end()
    }
}
