//! Shared per-receipt JSON shapes and streaming reconstruction

mod reader;
mod types;
mod writer;

pub(super) use reader::DecodedSchemaJson;
pub(super) use types::within_depth;
use types::{MAX_SCHEMA_BYTES, MAX_SCHEMA_FIELDS, MAX_SCHEMAS};
pub(super) use writer::SchemaJson;
