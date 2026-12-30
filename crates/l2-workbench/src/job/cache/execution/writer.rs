//! Bounded execution stream writer, envelope encoder, and atomic generation publisher

use super::{
    metadata::ExecutionGeneration,
    types::{
        COMPONENT_NAMES, Component, ENVELOPE_VERSION, EnvelopeRef, ExecutionCheckpointLimits,
        RESERVATION_BLOCK, STREAM_BUFFER_BYTES, WRITER_MEMORY_BYTES, corrupt,
        same_content_identity,
    },
};
use crate::job::{
    JobSnapshot, MemoryBudget, MemoryLease,
    cache::{
        Cache, Lease, database,
        error::{CacheError, Result},
        filesystem::HeldDirectory,
        key::StageKey,
        manager::{StateRecord, now_ns},
        memory,
        model::{CheckpointStatus, JOB_SNAPSHOT_VERSION},
        retired,
    },
};
use rusqlite::{TransactionBehavior, params};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    fs::{self, File, Metadata},
    io::{self, BufWriter, Write},
    path::PathBuf,
    rc::Rc,
};

// A private job has no competing cache tenants. Reuse a larger reservation
// across stream writes so the quota ledger does not sync for every copied page
const JOB_RESERVATION_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SHARED_RESERVATION_BYTES: u64 = 1024 * 1024;

pub(super) struct Budget {
    pub(super) cache: Cache,
    pub(super) key: StageKey,
    pub(super) token: String,
    pub(super) limits: ExecutionCheckpointLimits,
    pub(super) encoded_bytes: u64,
    pub(super) executor_bytes: u64,
    pub(super) available: u64,
    pub(super) failure: Option<CacheError>,
}

impl Budget {
    fn reservation_block(&self) -> u64 {
        if self.cache.inner.dedicated_job {
            return JOB_RESERVATION_BYTES;
        }
        // A credit extension commits one SQLite transaction. Grow with bytes
        // already written and cap speculative shared credit at 1/128 of the
        // quota, retaining the original 4 KiB block for small checkpoints
        self.encoded_bytes
            .saturating_add(self.executor_bytes)
            .min(self.cache.max_bytes() / 128)
            .clamp(RESERVATION_BLOCK, MAX_SHARED_RESERVATION_BYTES)
    }

    pub(super) fn reserve(&mut self, count: u64) -> Result<()> {
        if count <= self.available {
            return Ok(());
        }
        let needed = count - self.available;
        let small = needed.max(RESERVATION_BLOCK);
        let mut block = needed.max(self.reservation_block());
        loop {
            match self
                .cache
                .reserve_execution_spare(&self.key, &self.token, block)
            {
                Ok(()) => break,
                // Preserve small writes near the quota. Only the exact deficit
                // can trigger eviction when even a small block cannot fit
                Err(CacheError::QuotaExceeded { .. }) if block > small => block = small,
                Err(CacheError::QuotaExceeded { .. }) => {
                    self.cache
                        .reserve_execution_capacity(&self.key, &self.token, needed)?;
                    block = needed;
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        self.available = self
            .available
            .checked_add(block)
            .ok_or(CacheError::SizeOverflow)?;
        Ok(())
    }
}

pub(super) struct ComponentWriter {
    pub(super) file: BufWriter<File>,
    pub(super) hash: Sha256,
    pub(super) bytes: u64,
    pub(super) executor: bool,
    pub(super) budget: Rc<RefCell<Budget>>,
}

/// Three bounded streams used to save an opaque execution generation
pub struct ExecutionWriter {
    pub(super) graph: ComponentWriter,
    pub(super) blobs: ComponentWriter,
    pub(super) executor: ComponentWriter,
}

impl std::fmt::Debug for ExecutionWriter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecutionWriter")
            .finish_non_exhaustive()
    }
}

impl ExecutionWriter {
    /// Returns graph, blob, and executor streams in that order
    pub fn streams(&mut self) -> (&mut dyn Write, &mut dyn Write, &mut dyn Write) {
        (&mut self.graph, &mut self.blobs, &mut self.executor)
    }
}

impl Write for ComponentWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let count = u64::try_from(bytes.len()).map_err(|_| io::Error::other("write too large"))?;
        {
            let mut budget = self.budget.borrow_mut();
            if budget.failure.is_some() {
                return Err(io::Error::other("checkpoint writer already failed"));
            }
            let (used, limit) = if self.executor {
                (budget.executor_bytes, budget.limits.max_executor_bytes)
            } else {
                (budget.encoded_bytes, budget.limits.max_encoded_bytes)
            };
            let Some(required) = used.checked_add(count) else {
                budget.failure = Some(CacheError::SizeOverflow);
                return Err(io::Error::other("checkpoint stream size overflow"));
            };
            if required > limit {
                budget.failure = Some(CacheError::QuotaExceeded {
                    limit_bytes: limit,
                    required_bytes: required,
                });
                return Err(io::Error::other("checkpoint stream limit exceeded"));
            }
            // Reserve before writing so simultaneous keys cannot overcommit the cache
            if let Err(error) = budget.reserve(count) {
                budget.failure = Some(error);
                return Err(io::Error::other("checkpoint cache quota unavailable"));
            }
        }
        match self.file.write(bytes) {
            Ok(written) => {
                let accepted = bytes
                    .get(..written)
                    .ok_or_else(|| io::Error::other("invalid write count"))?;
                self.hash.update(accepted);
                let written =
                    u64::try_from(written).map_err(|_| io::Error::other("write too large"))?;
                self.bytes += written;
                let mut budget = self.budget.borrow_mut();
                budget.available -= written;
                if self.executor {
                    budget.executor_bytes += written;
                } else {
                    budget.encoded_bytes += written;
                }
                usize::try_from(written).map_err(|_| io::Error::other("write too large"))
            }
            Err(error) => {
                let message = error.to_string();
                self.budget.borrow_mut().failure = Some(error.into());
                Err(io::Error::other(message))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.flush() {
            Ok(()) => Ok(()),
            Err(error) => {
                let message = error.to_string();
                self.budget.borrow_mut().failure = Some(error.into());
                Err(io::Error::other(message))
            }
        }
    }
}

struct PendingGeneration {
    cache: Cache,
    token: String,
    path: PathBuf,
    rename_attempted: bool,
}

impl Drop for PendingGeneration {
    fn drop(&mut self) {
        // A failed rename or commit can be ambiguous, so recovery inspects the pointer first
        if self.rename_attempted {
            return;
        }
        match fs::remove_dir_all(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return,
        }
        if let Ok(connection) = database::open_writer(&self.cache.inner.state_root) {
            let _ = connection.execute(
                "DELETE FROM execution_reservations WHERE token = ?1",
                [&self.token],
            );
        }
    }
}

impl Lease {
    /// Saves all execution streams and the snapshot as one durable generation
    ///
    /// The caller must validate recipes and exclude secret material before invoking this method
    /// The caller also accounts for metadata while constructing it inside the callback
    ///
    /// # Errors
    /// Returns an error for memory admission, quota, I/O, integrity, serialization, or database failures
    pub fn save_active<F>(
        &mut self,
        snapshot: &JobSnapshot,
        limits: ExecutionCheckpointLimits,
        write: F,
    ) -> Result<()>
    where
        F: FnOnce(&mut ExecutionWriter) -> Result<Value>,
    {
        self.save_active_generation(snapshot, limits, write)
            .map(|_| ())
    }

    /// Save a generation and return its identity without rereading the Case streams
    ///
    /// The identity can be used to update metadata while the same lease remains held.
    /// The same recipe, memory, and metadata requirements as [`Self::save_active`] apply.
    /// The metadata serializer is called twice and must produce a stable representation
    ///
    /// # Errors
    /// Returns an error for memory, quota, I/O, integrity, serialization, or database failures
    pub fn save_active_generation<F, T>(
        &mut self,
        snapshot: &JobSnapshot,
        limits: ExecutionCheckpointLimits,
        write: F,
    ) -> Result<ExecutionGeneration>
    where
        F: FnOnce(&mut ExecutionWriter) -> Result<T>,
        T: Serialize,
    {
        if !snapshot.is_valid_checkpoint() {
            return Err(CacheError::CorruptCheckpoint);
        }
        self.cache.inner.check_locations()?;
        let memory_budget = self.cache.memory_budget();
        // These buffers are owned by the cache, independently of the caller's codecs
        let _writer_memory = memory::reserve(memory_budget, WRITER_MEMORY_BYTES)?;
        self.cache.clear_execution_debris(self.key.as_str())?;
        let staging_key = self
            .cache
            .inner
            .staging
            .open_child_or_create(self.key.as_str())?;
        let (name, directory) = staging_key.create_private_child("active-")?;
        let token = format!("{}/{name}", self.key.as_str());
        let mut pending = PendingGeneration {
            cache: self.cache.clone(),
            token: token.clone(),
            path: directory.path().to_path_buf(),
            rename_attempted: false,
        };
        self.cache
            .reserve_execution_capacity(&self.key, &token, 0)?;
        let budget = Rc::new(RefCell::new(Budget {
            cache: self.cache.clone(),
            key: self.key.clone(),
            token: token.clone(),
            limits,
            encoded_bytes: 0,
            executor_bytes: 0,
            available: 0,
            failure: None,
        }));
        let prepared =
            write_generation(&directory, &budget, snapshot, limits, memory_budget, write)?;
        let _quota = self.cache.inner.quota_lock()?;
        let state_bytes = prepared
            .envelope_json
            .len()
            .checked_add(prepared.snapshot_json.len())
            .ok_or(CacheError::SizeOverflow)?;
        self.cache
            .reserve_state(&self.key, state_bytes, StateRecord::Execution)?;
        let entry_root = self
            .cache
            .inner
            .entries
            .open_child_or_create(self.key.as_str())?;
        self.cache.inner.entries.sync()?;
        // Once rename is attempted, leave uncertain outcomes for lock-protected recovery
        pending.rename_attempted = true;
        staging_key.rename_child_to(&name, &entry_root)?;
        staging_key.sync()?;
        entry_root.sync()?;
        let relative = format!("{}/{name}", self.key.as_str());
        let old = publish(
            self,
            &token,
            &relative,
            &prepared.envelope_json,
            &prepared.snapshot_json,
            prepared.bytes,
        )?;
        if let Some(old) = old {
            // The new pointer is durable before the old generation can be removed
            let _ = retired::cleanup(&self.cache.inner, self.key.as_str(), &old);
        }
        Ok(ExecutionGeneration::new(
            relative,
            prepared.components,
            &prepared.envelope_json,
        ))
    }
}

struct PreparedGeneration {
    envelope_json: String,
    snapshot_json: String,
    bytes: u64,
    components: [Component; 3],
    _memory: Option<MemoryLease>,
}

fn write_generation<F, T>(
    directory: &HeldDirectory,
    budget: &Rc<RefCell<Budget>>,
    snapshot: &JobSnapshot,
    limits: ExecutionCheckpointLimits,
    memory_budget: Option<&MemoryBudget>,
    write: F,
) -> Result<PreparedGeneration>
where
    F: FnOnce(&mut ExecutionWriter) -> Result<T>,
    T: Serialize,
{
    let component = |name: &str, executor| -> Result<ComponentWriter> {
        Ok(ComponentWriter {
            file: BufWriter::with_capacity(STREAM_BUFFER_BYTES, directory.create_new_file(name)?),
            hash: Sha256::new(),
            bytes: 0,
            executor,
            budget: Rc::clone(budget),
        })
    };
    let mut writer = ExecutionWriter {
        graph: component(COMPONENT_NAMES[0], false)?,
        blobs: component(COMPONENT_NAMES[1], false)?,
        executor: component(COMPONENT_NAMES[2], true)?,
    };
    let result = write(&mut writer);
    if let Some(error) = budget.borrow_mut().failure.take() {
        return Err(error);
    }
    let metadata = result?;
    let ExecutionWriter {
        graph,
        blobs,
        executor,
    } = writer;
    let (graph, graph_file) = finish_component(graph)?;
    let (blobs, blobs_file) = finish_component(blobs)?;
    let (executor, executor_file) = finish_component(executor)?;
    let components = [graph, blobs, executor];
    let written_files = [graph_file, blobs_file, executor_file];
    let envelope = EnvelopeRef {
        version: ENVELOPE_VERSION,
        revision: 0,
        snapshot_version: JOB_SNAPSHOT_VERSION,
        snapshot,
        metadata: &metadata,
        components: &components,
    };
    let encoded = memory::json_size_bounded(&envelope, limits.max_metadata_bytes)?;
    let envelope_memory = memory::reserve(memory_budget, memory::checkpoint_charge(encoded)?)?;
    let envelope_json = encode_sized_envelope(&envelope, encoded)?;
    let envelope_bytes =
        u64::try_from(envelope_json.len()).map_err(|_| CacheError::SizeOverflow)?;
    {
        let mut budget = budget.borrow_mut();
        budget.reserve(envelope_bytes)?;
        budget.available -= envelope_bytes;
    }
    let snapshot_json = serde_json::to_string(snapshot)?;
    for ((name, expected), written) in COMPONENT_NAMES.iter().zip(&components).zip(&written_files) {
        // The open writer and named file must still identify the same synced object
        let held = written.file.metadata()?;
        let named = directory.open_file(name)?.metadata()?;
        if held.len() != expected.bytes
            || !same_content_identity(&written.synced_metadata, &held)
            || !same_content_identity(&held, &named)
        {
            return Err(corrupt());
        }
    }
    directory.sync()?;
    let total = components.iter().try_fold(envelope_bytes, |sum, item| {
        sum.checked_add(item.bytes).ok_or(CacheError::SizeOverflow)
    })?;
    Ok(PreparedGeneration {
        envelope_json,
        snapshot_json,
        bytes: total,
        components,
        _memory: envelope_memory,
    })
}

pub(super) struct WrittenFile {
    pub(super) file: File,
    pub(super) synced_metadata: Metadata,
}

pub(super) fn finish_component(mut component: ComponentWriter) -> Result<(Component, WrittenFile)> {
    component.file.flush()?;
    let before = component.file.get_ref().metadata()?;
    component.file.get_ref().sync_all()?;
    let synced_metadata = component.file.get_ref().metadata()?;
    if before.len() != component.bytes || !same_content_identity(&before, &synced_metadata) {
        return Err(corrupt());
    }
    let file = component
        .file
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    let digest = Component {
        directory: None,
        bytes: component.bytes,
        sha256: l2_core::hex::encode_hex(&component.hash.finalize()),
    };
    Ok((
        digest,
        WrittenFile {
            file,
            synced_metadata,
        },
    ))
}

fn encode_envelope<T: Serialize + ?Sized>(
    envelope: &EnvelopeRef<'_, T>,
    limit: u64,
) -> Result<String> {
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut bytes = Vec::new();
    let _ = bytes.try_reserve(limit_usize.min(64 * 1024));
    let mut output = crate::serialization::BoundedWriter::new(bytes, limit);
    let result = serde_json::to_writer(&mut output, envelope);
    if output.exceeded() || output.overflowed() {
        return Err(CacheError::MetadataTooLarge {
            limit_bytes: limit_usize,
            actual_bytes: limit_usize.saturating_add(1),
        });
    }
    result?;
    String::from_utf8(output.into_inner())
        .map_err(|_| CacheError::InvalidInput("checkpoint JSON is not UTF-8"))
}

pub(super) fn encode_sized_envelope<T: Serialize + ?Sized>(
    envelope: &EnvelopeRef<'_, T>,
    expected_bytes: u64,
) -> Result<String> {
    // A caller-provided serializer must not grow after memory has been admitted
    let encoded = match encode_envelope(envelope, expected_bytes) {
        Err(CacheError::MetadataTooLarge { .. }) => {
            return Err(CacheError::InvalidInput(
                "checkpoint metadata changed while serializing",
            ));
        }
        result => result?,
    };
    if u64::try_from(encoded.len()).map_err(|_| CacheError::SizeOverflow)? != expected_bytes {
        return Err(CacheError::InvalidInput(
            "checkpoint metadata changed while serializing",
        ));
    }
    Ok(encoded)
}

fn publish(
    lease: &Lease,
    token: &str,
    relative: &str,
    envelope: &str,
    snapshot: &str,
    bytes: u64,
) -> Result<Option<String>> {
    let mut connection = database::open_writer(&lease.cache.inner.state_root)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let old = retired::record_current(
        &transaction,
        &lease.cache.inner.entries,
        retired::Current::Execution,
        lease.key.as_str(),
        relative,
    )?;
    transaction.execute(
        "INSERT INTO executions(key, relative_path, envelope_json, bytes) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key) DO UPDATE SET relative_path = excluded.relative_path, envelope_json = excluded.envelope_json, bytes = excluded.bytes",
        params![lease.key.as_str(), relative, envelope, i64::try_from(bytes).map_err(|_| CacheError::SizeOverflow)?],
    )?;
    transaction.execute(
        "INSERT INTO checkpoints(key, status, snapshot_version, snapshot_json, updated_ns) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(key) DO UPDATE SET status = excluded.status, snapshot_version = excluded.snapshot_version, snapshot_json = excluded.snapshot_json, updated_ns = excluded.updated_ns",
        params![lease.key.as_str(), CheckpointStatus::Active.to_database(), i64::from(JOB_SNAPSHOT_VERSION), snapshot, now_ns()],
    )?;
    if transaction.execute(
        "DELETE FROM execution_reservations WHERE token = ?1 AND key = ?2",
        params![token, lease.key.as_str()],
    )? != 1
    {
        return Err(CacheError::CorruptDatabase);
    }
    transaction.commit()?;
    Ok(old)
}
