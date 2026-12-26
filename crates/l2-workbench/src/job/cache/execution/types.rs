//! Execution checkpoint wire types, limits, active handle, and filesystem identity checks

use super::metadata::ExecutionGeneration;
use crate::job::{
    JobSnapshot, MemoryLease,
    cache::{
        Cache, Lease,
        error::{CacheError, Result},
        filesystem::HeldDirectory,
        manifest::safe_entry_path,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{File, Metadata},
    io::Read,
    marker::PhantomData,
};

pub(super) const ENVELOPE_VERSION: u32 = 3;
pub(super) const COMPONENT_NAMES: [&str; 3] = ["graph", "blobs", "executor"];
pub(super) const MAX_RELATIVE_PATH_BYTES: i64 = 256;
pub(super) const RESERVATION_BLOCK: u64 = 4096;
pub(super) const STREAM_BUFFER_BYTES: usize = 8 * 1024;
pub(super) const WRITER_MEMORY_BYTES: u64 = 3 * 8 * 1024 + 4096;
pub(super) const HASH_BUFFER_BYTES: usize = 16 * 1024;
pub(super) const HASH_MEMORY_BYTES: u64 = 16 * 1024 + 4096;

/// Bounds for the encoded case streams, executor stream, and complete JSON envelope
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionCheckpointLimits {
    /// Maximum combined graph and blob stream size
    pub max_encoded_bytes: u64,
    /// Maximum executor stream size
    pub max_executor_bytes: u64,
    /// Maximum serialized snapshot, metadata, and manifest envelope size
    pub max_metadata_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Component {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) directory: Option<String>,
    pub(super) bytes: u64,
    pub(super) sha256: String,
}

#[derive(Serialize)]
pub(super) struct EnvelopeRef<'a, T: ?Sized> {
    pub(super) version: u32,
    pub(super) revision: u64,
    pub(super) snapshot_version: u32,
    pub(super) snapshot: &'a JobSnapshot,
    pub(super) metadata: &'a T,
    pub(super) components: &'a [Component; 3],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    pub(super) version: u32,
    #[serde(default)]
    pub(super) revision: Option<u64>,
    pub(super) snapshot_version: u32,
    pub(super) snapshot: JobSnapshot,
    pub(super) metadata: Value,
    pub(super) components: [Component; 3],
}

pub(super) const fn envelope_revision(version: u32, revision: Option<u64>) -> Option<u64> {
    match (version, revision) {
        (1, None) => Some(0),
        (2 | ENVELOPE_VERSION, Some(revision)) => Some(revision),
        _ => None,
    }
}

/// A verified execution generation pinned by its exclusive lease
///
/// When a memory budget is attached, the decoded snapshot and metadata remain charged until drop
pub struct ActiveExecution<'lease> {
    pub(super) generation: ExecutionGeneration,
    pub(super) snapshot: JobSnapshot,
    pub(super) metadata: Value,
    pub(super) graph: File,
    pub(super) blobs: File,
    pub(super) executor: File,
    pub(super) executor_bytes: u64,
    pub(super) _lease: PhantomData<&'lease Lease>,
    pub(super) _memory: Option<MemoryLease>,
}

impl std::fmt::Debug for ActiveExecution<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActiveExecution")
            .finish_non_exhaustive()
    }
}

impl ActiveExecution<'_> {
    /// Returns the identity of this verified checkpoint revision and its immutable streams
    #[must_use]
    pub const fn generation(&self) -> &ExecutionGeneration {
        &self.generation
    }

    /// Returns the job snapshot committed with these streams
    #[must_use]
    pub const fn snapshot(&self) -> &JobSnapshot {
        &self.snapshot
    }

    /// Returns the caller's metadata committed with these streams
    #[must_use]
    pub const fn metadata(&self) -> &Value {
        &self.metadata
    }

    /// Returns the executor stream size verified for this generation
    #[must_use]
    pub const fn executor_bytes(&self) -> u64 {
        self.executor_bytes
    }

    /// Returns graph, blob, and executor readers in that order
    pub fn streams(&mut self) -> (&mut dyn Read, &mut dyn Read, &mut dyn Read) {
        (&mut self.graph, &mut self.blobs, &mut self.executor)
    }
}

pub(super) fn same_content_identity(left: &Metadata, right: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev()
            && left.ino() == right.ino()
            && left.len() == right.len()
            && left.mtime() == right.mtime()
            && left.mtime_nsec() == right.mtime_nsec()
            && left.ctime() == right.ctime()
            && left.ctime_nsec() == right.ctime_nsec()
            && left.nlink() == 1
            && right.nlink() == 1
    }
    #[cfg(not(unix))]
    {
        left.len() == right.len() && left.modified().ok() == right.modified().ok()
    }
}

pub(super) fn corrupt() -> CacheError {
    CacheError::CorruptEntry("execution checkpoint is corrupt".to_owned())
}

pub(super) fn valid_cursor_directory(name: &str) -> bool {
    name.strip_prefix("cursor-").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.len() <= 64
            && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

pub(super) fn generation_directory(
    cache: &Cache,
    key: &str,
    relative: &str,
) -> Result<HeldDirectory> {
    let path = safe_entry_path(cache.inner.entries.path(), key, relative)?;
    let generation = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(corrupt)?;
    if !generation.starts_with("active-") {
        return Err(corrupt());
    }
    cache.inner.entries.open_child(key)?.open_child(generation)
}
