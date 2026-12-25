//! Durable versioned execution checkpoints and immutable Case stream verification

use super::{
    Cache, Lease, database,
    error::{CacheError, Result},
    filesystem::HeldDirectory,
    manager::{column_length, now_ns},
    memory,
    model::{CheckpointStatus, JOB_SNAPSHOT_VERSION},
};
use crate::job::{JobSnapshot, MemoryLease};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

mod cleanup;
mod loader;
mod metadata;
mod types;
mod update;
mod writer;

pub(super) use cleanup::cleanup_cursor_debris;
use loader::{load_validated_envelope, verified_component};
pub use metadata::ExecutionGeneration;
pub use types::{ActiveExecution, ExecutionCheckpointLimits};
use types::{
    Component, ENVELOPE_VERSION, EnvelopeRef, HASH_MEMORY_BYTES, STREAM_BUFFER_BYTES,
    WRITER_MEMORY_BYTES, envelope_revision, generation_directory, same_content_identity,
    valid_cursor_directory,
};
pub use writer::ExecutionWriter;
use writer::{Budget, ComponentWriter, WrittenFile, encode_sized_envelope, finish_component};
