//! Bounded provenance graph for retained source bytes and explicit observations

pub(crate) mod bounded;
mod case;
mod error;
mod graph;
mod model;
mod preflight;
mod published;
mod receipt_verification;
mod record;
mod scan;

// Receipt generation and validation use the same reserved kind and selection rule
pub(crate) const FLOW_SELECTION_KIND: &str = "index_flow_selection";
pub(crate) const FLOW_SELECTION_PREDICATE: &str =
    "source_interface_vlan_bidirectional_unfragmented_transport_tuple";

pub use case::{
    Case, CaseIdentity, CasePrefixBinding, CaseResourceLimits, CaseResourceUsage,
    CaseSnapshotLimits, CaseSnapshotUsage, CheckedByteMappingCursor, EdgeDescription,
    MAX_BLOB_TOTAL_BYTES, MAX_BLOBS, MAX_CASE_JSON_BYTES, MAX_EDGES, MAX_LIMITATION_BYTES,
    MAX_LIMITATIONS, MAX_LOGICAL_EDGES, MAX_NODE_DETAILS_BYTES, MAX_NODE_KIND_BYTES,
    MAX_NODE_RANGES, MAX_NODES, MAX_PAGED_EDGES, MAX_REASON_BYTES, MAX_RELATION_BYTES,
    MAX_SOURCE_ALIASES, MAX_SOURCE_LABEL_BYTES, MAX_SOURCES, MAX_TOTAL_DETAILS_BYTES,
    MAX_TOTAL_SOURCE_RANGES, RetainedEdge, SCHEMA_VERSION, clip_byte_mappings,
    clip_byte_mappings_with_memory,
};
pub use error::EvidenceError;
pub use graph::{DiskGraph, EdgeFilter, EdgePages, GraphBatch, GraphMetadata, GraphRead};
pub use model::{Blob, ByteMapping, Edge, EvidenceStatus, Node, Source, SourceRange};
pub use published::{
    PUBLISHED_EVIDENCE_ENCODING_VERSION, PrepackedReceipt, PublishedCaseUsage, PublishedEvent,
    PublishedEvidenceLimits, ReceiptPacker, canonicalize_json, decode_published_evidence,
    visit_published_evidence, write_published_case, write_published_case_single_threaded,
};
pub use receipt_verification::{
    IndexFlowSelectionVerification, ReceiptVerificationError, ReceiptVerificationLimits,
    verify_index_flow_selection,
};
pub use scan::{
    DEFAULT_IMPORT_SCAN_BYTES, ImportScanMode, ImportScanOptions, ImportScanReport,
    MAX_ASCII_PREVIEW_BYTES, MAX_IMPORT_FINDINGS, MIN_ASCII_STRING_BYTES,
};
