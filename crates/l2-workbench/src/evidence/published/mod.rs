//! Streaming publication records and their canonical evidence representation

mod api;
mod arena_json;
mod blob_index;
mod blob_stream;
mod canonical;
mod canonical_json;
mod details_budget;
mod format;
mod reader;
pub(in crate::evidence) mod receipts;
mod runs;
mod schema;
mod scratch;
mod view;
mod writer;

pub use api::{
    PUBLISHED_EVIDENCE_ENCODING_VERSION, PublishedCaseUsage, PublishedEvent,
    PublishedEvidenceLimits,
};
pub use arena_json::canonicalize_json;
pub use reader::{decode_published_evidence, visit_published_evidence};
pub use receipts::{PrepackedReceipt, ReceiptPacker};
pub use writer::{write_published_case, write_published_case_single_threaded};
