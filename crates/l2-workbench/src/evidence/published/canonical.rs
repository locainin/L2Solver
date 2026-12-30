//! Canonical version-two records shared by identity and publication

use super::super::{
    Case, GraphRead,
    case::payloads::{Descriptor, EXTERNAL},
};
use super::{blob_index::BlobIndex, scratch::Scratch};
use super::{scratch::Charge, view::View};
use serde::{
    Serialize,
    ser::{SerializeSeq, SerializeStruct},
};
use serde_json::Value;
use std::{borrow::Cow, io};

pub(super) const HASH_DOMAIN: &[u8] = b"l2solver-export-case-v2\0";
pub(super) const PLACEHOLDER: &str = concat!(
    "case-", "00000000", "00000000", "00000000", "00000000", "00000000", "00000000", "00000000",
    "00000000"
);

#[derive(Serialize)]
pub(super) struct Metadata {
    pub(super) schema_version: u32,
    pub(super) collection_complete: bool,
    pub(super) blob_byte_limit: Option<usize>,
}

impl Metadata {
    pub(super) const fn of(case: &Case) -> Self {
        Self {
            schema_version: case.schema_version(),
            collection_complete: case.collection_complete(),
            blob_byte_limit: case.blob_byte_limit(),
        }
    }
}

/// Field order defines the existing content-derived Case ID
#[derive(Serialize)]
pub(super) struct CanonicalRecord<'a, S, N, E, L> {
    pub(super) case_id: &'a str,
    pub(super) scope: &'a Value,
    pub(super) metadata: Metadata,
    pub(super) sources: S,
    pub(super) blobs: &'a BlobRecords<'a>,
    pub(super) nodes: N,
    pub(super) edges: E,
    pub(super) limitations: L,
}

pub(super) struct BlobRecords<'a> {
    view: View<'a>,
    pub(super) index: BlobIndex,
    scratch: &'a Scratch,
}

impl<'a> BlobRecords<'a> {
    pub(super) fn new(view: View<'a>, count: usize, scratch: &'a Scratch) -> io::Result<Self> {
        let mut index = BlobIndex::new(count, scratch)?;
        for page in view.nodes() {
            for node in page?.iter() {
                index.register(node, view, scratch)?;
                if node.details.get("representation").and_then(Value::as_str) == Some("json_blob")
                    && let Some(id) = node.blob.as_deref()
                {
                    index.mark_inline(
                        view.blob_position(id)?,
                        node.kind == "record_parse_receipt",
                    )?;
                }
            }
        }
        index.check_sources(view)?;
        Ok(Self {
            view,
            index,
            scratch,
        })
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = io::Result<BlobRecord<'_>>> {
        self.index.flags().map(|row| {
            let (index, flags) = row?;
            let mut charge = None;
            let (mut id, mut length, mut bytes) = match self.view {
                View::Memory(case) => {
                    let blob = case
                        .blobs()
                        .get(index)
                        .ok_or_else(|| io::Error::other("missing blob"))?;
                    (
                        Cow::Borrowed(blob.id.as_str()),
                        blob.bytes.len(),
                        Cow::Borrowed(blob.bytes.as_slice()),
                    )
                }
                View::Disk(graph) => {
                    let (id, length) = graph.blob_descriptor(index)?;
                    (Cow::Owned(id), length, Cow::Owned(Vec::new()))
                }
            };
            let packed = self.index.report(Some(&id))?;
            if let View::Disk(graph) = self.view
                && (flags.is_some() || packed.is_some())
            {
                // Only the current inline JSON receipt needs contiguous parsing
                charge = Some(self.scratch.claim(length as u64)?);
                let buffer = bytes.to_mut();
                buffer.try_reserve_exact(length).map_err(io::Error::other)?;
                while buffer.len() < length {
                    let count = (length - buffer.len()).min(64 * 1024);
                    buffer.extend(graph.blob_range(&id, buffer.len() as u64, count)?);
                }
            }
            // A second blob containing the original bytes would duplicate a
            // canonical index entry. Reject before writing any output
            if self.index.is_original(&id)? {
                return Err(io::Error::other("duplicate recovery receipt blob"));
            }
            if let Some(report) = packed {
                let expanded = self.scratch.claim(report.scratch_bytes())?;
                let decoded = if bytes.starts_with(EXTERNAL) {
                    let descriptor = Descriptor::parse(&bytes).map_err(io::Error::other)?;
                    let _packed = self.scratch.claim(descriptor.length as u64)?;
                    let package = match self.view {
                        View::Memory(case) => case
                            .payloads
                            .read(index, &descriptor)
                            .map_err(io::Error::other)?,
                        View::Disk(graph) => graph.read_package(index, &descriptor)?,
                    };
                    report.decode(&package)?
                } else {
                    report.decode(&bytes)?
                };
                bytes = Cow::Owned(decoded);
                length = report.length;
                id = Cow::Owned(report.into_owned().id);
                charge = Some(expanded);
            }
            Ok(BlobRecord {
                id,
                length,
                bytes,
                inline: flags.is_some(),
                schema: flags.unwrap_or_default(),
                scratch: self.scratch,
                _charge: charge,
            })
        })
    }
}

impl Serialize for BlobRecords<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.index.len()))?;
        for blob in self.iter() {
            seq.serialize_element(&blob.map_err(serde::ser::Error::custom)?)?;
        }
        seq.end()
    }
}

pub(super) struct BlobRecord<'a> {
    id: Cow<'a, str>,
    length: usize,
    bytes: Cow<'a, [u8]>,
    _charge: Option<Charge<'a>>,
    inline: bool,
    schema: bool,
    scratch: &'a Scratch,
}

impl BlobRecord<'_> {
    pub(super) const fn normalized(&self) -> NormalizedBlob<'_> {
        NormalizedBlob(self)
    }

    fn serialize_with<S: serde::Serializer>(
        &self,
        serializer: S,
        normalized: bool,
    ) -> Result<S::Ok, S::Error> {
        let mut record =
            serializer.serialize_struct("BlobRecord", if self.inline { 3 } else { 2 })?;
        record.serialize_field("id", &self.id)?;
        record.serialize_field("byte_length", &self.length)?;
        if self.inline && self.schema && normalized && super::schema::within_depth(&self.bytes) {
            record.serialize_field(
                "schema_payload",
                &super::schema::SchemaJson {
                    bytes: &self.bytes,
                    scratch: self.scratch,
                },
            )?;
        } else if self.inline {
            record.serialize_field(
                "inline_payload",
                &super::canonical_json::CanonicalJson {
                    bytes: &self.bytes,
                    scratch: self.scratch,
                },
            )?;
        }
        record.end()
    }
}

impl Serialize for BlobRecord<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize_with(serializer, false)
    }
}

pub(super) struct NormalizedBlob<'a>(&'a BlobRecord<'a>);

impl Serialize for NormalizedBlob<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize_with(serializer, true)
    }
}
