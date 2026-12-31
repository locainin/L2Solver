//! Canonical version-two records shared by identity and publication

use super::super::Case;
use super::{blob_index::BlobIndex, scratch::Scratch, view::View};
use serde::Serialize;
use serde_json::Value;
use std::io;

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

#[derive(Clone, Copy)]
pub(super) enum Pass {
    Identity,
    Output,
}

pub(super) struct BlobRecords<'a> {
    pub(super) view: View<'a>,
    pub(super) index: BlobIndex,
    pub(super) scratch: &'a Scratch,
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
}
