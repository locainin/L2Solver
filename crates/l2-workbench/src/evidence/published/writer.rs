//! Write one Case using bounded shared strings and compact graph references

use super::super::{Case, DiskGraph, SourceRange, record::RecordRef};
use super::view::{Section, View};
use super::{
    PublishedCaseUsage,
    canonical::{BlobRecords, CanonicalRecord, HASH_DOMAIN, PLACEHOLDER},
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
    collections::HashMap,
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
    publish(View::Memory(case), None, scope, ordinal, writer, budget)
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
            publish(View::Disk(self), limit, scope, ordinal, writer, budget)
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
) -> io::Result<PublishedCaseUsage> {
    if ordinal == 0 {
        return Err(io::Error::other("evidence ordinal must be one-based"));
    }
    let scratch = Scratch::new(budget)?;
    let (counts, metadata) = case.header(blob_limit)?;
    let blobs = BlobRecords::new(case, counts.blobs, &scratch)?;
    let canonical = CanonicalRecord {
        case_id: PLACEHOLDER,
        scope,
        metadata,
        sources: Section(|| case.sources()),
        blobs: &blobs,
        nodes: super::receipts::LogicalNodes(case, &blobs.index),
        edges: Section(|| case.edges()),
        limitations: Section(|| case.limitations()),
    };
    let mut hash = Sha256Writer::new();
    // The ordinal preserves identity when equal Cases are selected more than once
    hash.update(HASH_DOMAIN);
    hash.update(ordinal.to_be_bytes());
    serde_json::to_writer(&mut hash, &canonical).map_err(|error| scratch.error(error))?;
    hash.write_all(b"\n")?;
    let case_id = format!("case-{}", hash.finalize_hex());

    let dictionary = build_dictionary(case, &scratch)?;
    let mut output = BoundedWriter::new(writer, u64::MAX);
    let header = HeaderRef {
        version: VERSION,
        case_id: &case_id,
        ordinal,
        scope,
        metadata: &canonical.metadata,
        strings: &dictionary.values,
        counts,
    };
    write_graph(&mut output, case, canonical.blobs, &header, &dictionary)
        .map_err(|error| scratch.error(error))?;
    scratch.check()?;
    Ok(PublishedCaseUsage {
        case_id,
        encoded_bytes: output.written(),
    })
}

fn build_dictionary(case: View<'_>, scratch: &Scratch) -> io::Result<Dictionary> {
    // Dictionary entries must survive the page that first introduced them
    let mut dictionary = Dictionary::default();
    // Keep graph kinds and relationship text ahead of less frequently repeated details
    for page in case.nodes() {
        for node in page?.iter() {
            dictionary.add(&node.kind, scratch)?;
        }
    }
    for page in case.edges() {
        for edge in page?.iter() {
            dictionary.add(&edge.relation, scratch)?;
            dictionary.add(&edge.reason, scratch)?;
        }
    }
    for page in case.nodes() {
        for node in page?.iter() {
            if let Value::Object(fields) = &node.details {
                for (key, value) in fields {
                    dictionary.add(key, scratch)?;
                    if let Value::String(text) = value {
                        // Digests are usually unique and would crowd useful shared descriptions out
                        if !(text.starts_with("sha256:")
                            || text.len() == 64
                                && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
                        {
                            dictionary.add(text, scratch)?;
                        }
                    }
                }
            }
        }
    }
    Ok(dictionary)
}

fn write_graph<W: Write>(
    output: &mut BoundedWriter<W>,
    case: View<'_>,
    blobs: &BlobRecords<'_>,
    header: &HeaderRef<'_>,
    dictionary: &Dictionary,
) -> io::Result<()> {
    write_record(output, "header", header)?;
    for page in case.sources() {
        for source in page?.iter() {
            write_record(output, "source", source)?;
        }
    }
    for blob in blobs.iter() {
        write_record(output, "blob", &blob?.normalized())?;
    }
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
    for page in case.edges() {
        let page = page?;
        let mut edges = page.as_ref();
        while let Some((edge, rest)) = edges.split_first() {
            // Encode only consecutive identical descriptions and keep every edge position
            if let Some(run) = next_run(edges) {
                let record = (
                    edge.from,
                    edge.to,
                    run.from_step,
                    run.to_step,
                    run.length,
                    dictionary.reference(&edge.relation),
                    edge.status,
                    dictionary.reference(&edge.reason),
                );
                write_record(output, "edge_run", &record)?;
                edges = edges
                    .get(run.length..)
                    .ok_or_else(|| io::Error::other("invalid evidence edge run"))?;
                continue;
            }
            let record = (
                edge.from,
                edge.to,
                dictionary.reference(&edge.relation),
                edge.status,
                dictionary.reference(&edge.reason),
            );
            write_record(output, "edge", &record)?;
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
