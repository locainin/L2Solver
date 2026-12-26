//! Bounded ZIP archive inspection, EOCD/ZIP64 parsing, central-directory checks, and extraction

mod api;
mod directory;
mod eocd;
mod members;

#[cfg(test)]
pub(in crate::artifact) use api::has_zip_end_record_with_memory;
pub(in crate::artifact) use api::{
    find_zip_eocd_for_slice, inspect_zip_at_depth_with_preparsed_eocd,
};
pub use api::{
    has_zip_end_record, inspect_zip, inspect_zip_at_depth, inspect_zip_at_depth_with_memory,
    inspect_zip_at_depth_with_operation_budget, inspect_zip_from_reader_with_source_sha256,
    inspect_zip_from_reader_with_source_sha256_and_memory, inspect_zip_with_limits,
};
pub(in crate::artifact) use eocd::EocdSelection;
