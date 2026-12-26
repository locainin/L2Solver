//! Validated, content-addressed evidence Case graph and its indexing, storage, and validation

use super::{
    EvidenceError, EvidenceStatus,
    model::{Blob, Edge, Node, Source, SourceRange},
};

mod codec;
#[cfg(test)]
#[path = "../../../tests/evidence/case_index.rs"]
mod index_tests;
mod integrity;
#[path = "../mapping.rs"]
mod mapping;
pub(super) mod memory;
mod model;
mod mutations;
mod prefix;
mod query;
mod snapshot;
#[path = "../transaction.rs"]
mod transaction;
mod validation;

use model::{EdgeIndexKey, EdgeLinks};
use mutations::copy_blob_bytes;
#[cfg(test)]
use query::edge_index_key;

pub(super) use integrity::{
    encoded_details_length, validate_content_id, validate_import_source_label, validate_label,
    validate_text,
};
pub use mapping::{CheckedByteMappingCursor, clip_byte_mappings, clip_byte_mappings_with_memory};
pub use model::{
    Case, CaseIdentity, CaseResourceLimits, CaseResourceUsage, MAX_BLOB_TOTAL_BYTES, MAX_BLOBS,
    MAX_CASE_JSON_BYTES, MAX_EDGES, MAX_LIMITATION_BYTES, MAX_LIMITATIONS, MAX_NODE_DETAILS_BYTES,
    MAX_NODE_KIND_BYTES, MAX_NODE_RANGES, MAX_NODES, MAX_REASON_BYTES, MAX_RELATION_BYTES,
    MAX_SOURCE_ALIASES, MAX_SOURCE_LABEL_BYTES, MAX_SOURCES, MAX_TOTAL_DETAILS_BYTES,
    MAX_TOTAL_SOURCE_RANGES, SCHEMA_VERSION,
};
pub use prefix::CasePrefixBinding;
pub use snapshot::{CaseSnapshotLimits, CaseSnapshotUsage};
