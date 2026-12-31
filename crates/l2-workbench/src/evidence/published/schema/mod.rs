//! Shared per-receipt JSON shapes and streaming reconstruction

mod reader;
mod types;

pub(super) use reader::DecodedSchemaJson;
pub(super) use types::{
    MAX_SCHEMA_BYTES, MAX_SCHEMA_FIELDS, MAX_SCHEMA_SOURCE_DEPTH, MAX_SCHEMAS,
};
