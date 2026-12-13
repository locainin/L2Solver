//! Exact Case snapshots split by wire format, reader, writer, and bounded I/O

mod api;
mod format;
mod io;
mod reader;
mod writer;

pub use api::{CaseSnapshotLimits, CaseSnapshotUsage};
