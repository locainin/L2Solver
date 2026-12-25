//! Bounded import scanning for file signatures, IP literals, and ASCII runs

mod engine;
mod model;

pub use model::{
    DEFAULT_IMPORT_SCAN_BYTES, ImportScanMode, ImportScanOptions, ImportScanReport,
    MAX_ASCII_PREVIEW_BYTES, MAX_IMPORT_FINDINGS, MIN_ASCII_STRING_BYTES,
};
