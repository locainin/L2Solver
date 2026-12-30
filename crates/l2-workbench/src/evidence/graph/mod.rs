//! Append-only evidence with stable logical positions and bounded SQLite readers

mod batch;
mod database;
mod edges;
mod links;
mod payloads;
mod publication;
mod ranges;
mod read;
mod schema;
mod seal;
mod verify;

pub use batch::GraphBatch;
pub use database::DiskGraph;
use database::{Io, invalid};
pub use edges::EdgePages;
pub use read::{EdgeFilter, GraphRead};
pub use seal::GraphMetadata;
use seal::Seal;

pub(super) const CHUNK: usize = 64 * 1024;
const PAGE: usize = 1024;
const PAGE_BYTES: usize = 1024 * 1024;
