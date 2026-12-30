//! Inspect, reuse, and atomically publish owned extraction and refinement directories

mod bounded;
mod budget_writer;
mod handle;
mod manifest;
mod publish;
mod reuse;
mod stamp;

pub use handle::{ResultDirectory, ResultIdentity, ResultKind, ReusedResult};
pub use manifest::verify_extract;
pub use publish::PublicationProgressError;

#[cfg(test)]
#[path = "../../tests/result_directory/mod.rs"]
mod tests;
