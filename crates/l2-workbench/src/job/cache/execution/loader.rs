//! Committed execution generation loading and streaming component hash verification

use super::{
    metadata::ExecutionGeneration,
    types::{
        ActiveExecution, COMPONENT_NAMES, Component, Envelope, ExecutionCheckpointLimits,
        HASH_BUFFER_BYTES, HASH_MEMORY_BYTES, MAX_RELATIVE_PATH_BYTES, corrupt, envelope_revision,
        generation_directory, same_content_identity, valid_cursor_directory,
    },
};
use crate::job::{
    MemoryBudget, MemoryLease,
    cache::{
        Lease, database,
        error::{CacheError, Result},
        filesystem::HeldDirectory,
        manager::column_length,
        memory,
        model::supports_job_snapshot_version,
    },
};
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    marker::PhantomData,
};

impl Lease {
    /// Opens only the committed generation and verifies all component hashes before returning
    ///
    /// # Errors
    /// Returns an error when memory admission, limits, paths, metadata, or integrity checks fail
    pub fn load_active(
        &self,
        limits: ExecutionCheckpointLimits,
    ) -> Result<Option<ActiveExecution<'_>>> {
        self.cache.inner.check_locations()?;
        let memory_budget = self.cache.memory_budget();
        let mut connection = database::open_connection(&self.cache.inner.state_root)?;
        let transaction = connection.transaction()?;
        let Some(loaded) = load_validated_envelope(
            &transaction,
            self.key.as_str(),
            limits,
            memory_budget,
            true,
            corrupt,
        )?
        else {
            return Ok(None);
        };
        let scratch = memory::reserve(memory_budget, HASH_MEMORY_BYTES)?;
        let streams = verify_streams(self, &loaded.relative, &loaded.envelope, loaded.streams)?;
        transaction.commit()?;
        let generation =
            ExecutionGeneration::new(loaded.relative, loaded.envelope.components, &loaded.json);
        drop(loaded.json);
        drop(loaded.transient);
        drop(scratch);
        Ok(Some(ActiveExecution {
            generation,
            snapshot: loaded.envelope.snapshot,
            metadata: loaded.envelope.metadata,
            graph: streams.graph,
            blobs: streams.blobs,
            executor: streams.executor,
            executor_bytes: streams.executor_bytes,
            _lease: PhantomData,
            _memory: loaded.retained,
        }))
    }
}

pub(super) struct LoadedEnvelope {
    pub(super) relative: String,
    pub(super) path_len: u64,
    pub(super) json: String,
    pub(super) envelope_size: u64,
    pub(super) recorded_bytes: i64,
    pub(super) envelope: Envelope,
    pub(super) revision: u64,
    pub(super) streams: u64,
    pub(super) total: u64,
    pub(super) retained: Option<MemoryLease>,
    pub(super) transient: Option<MemoryLease>,
}

pub(super) fn load_validated_envelope(
    transaction: &rusqlite::Transaction<'_>,
    key: &str,
    limits: ExecutionCheckpointLimits,
    memory_budget: Option<&MemoryBudget>,
    double_path_charge: bool,
    on_invalid: fn() -> CacheError,
) -> Result<Option<LoadedEnvelope>> {
    let rowid = transaction
        .query_row(
            "SELECT rowid FROM executions WHERE key = ?1",
            [key],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    let Some(rowid) = rowid else {
        return Ok(None);
    };
    let path_len = column_length(transaction, "executions", "relative_path", rowid)?;
    let envelope_size = column_length(transaction, "executions", "envelope_json", rowid)?;
    if path_len == 0
        || path_len > u64::try_from(MAX_RELATIVE_PATH_BYTES).map_err(|_| on_invalid())?
        || envelope_size > limits.max_metadata_bytes
    {
        return Err(on_invalid());
    }
    // Admit the retained decoded envelope and temporary strings before retrieving either
    let retained = memory::reserve(memory_budget, memory::metadata_charge(envelope_size)?)?;
    let path_charge = if double_path_charge {
        path_len.checked_mul(2).ok_or(CacheError::SizeOverflow)?
    } else {
        path_len
    };
    let transient_bytes = memory::serialized_charge(envelope_size)?
        .checked_add(path_charge)
        .ok_or(CacheError::SizeOverflow)?;
    let transient = memory::reserve(memory_budget, transient_bytes)?;
    let (relative, json, recorded_bytes): (String, String, i64) = transaction.query_row(
        "SELECT relative_path, envelope_json, bytes FROM executions WHERE rowid = ?1",
        [rowid],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let envelope: Envelope = serde_json::from_str(&json).map_err(|_| on_invalid())?;
    let revision = envelope_revision(envelope.version, envelope.revision).ok_or_else(on_invalid)?;
    if !supports_job_snapshot_version(envelope.snapshot_version)
        || !envelope.snapshot.is_valid_checkpoint()
    {
        return Err(on_invalid());
    }
    let [graph, blobs, executor] = &envelope.components;
    let encoded = graph
        .bytes
        .checked_add(blobs.bytes)
        .ok_or_else(on_invalid)?;
    let streams = encoded.checked_add(executor.bytes).ok_or_else(on_invalid)?;
    let total = streams.checked_add(envelope_size).ok_or_else(on_invalid)?;
    if encoded > limits.max_encoded_bytes
        || executor.bytes > limits.max_executor_bytes
        || u64::try_from(recorded_bytes).ok() != Some(total)
    {
        return Err(on_invalid());
    }
    Ok(Some(LoadedEnvelope {
        relative,
        path_len,
        json,
        envelope_size,
        recorded_bytes,
        envelope,
        revision,
        streams,
        total,
        retained,
        transient,
    }))
}

struct VerifiedStreams {
    graph: File,
    blobs: File,
    executor: File,
    executor_bytes: u64,
}

fn verify_streams(
    lease: &Lease,
    relative: &str,
    envelope: &Envelope,
    _streams: u64,
) -> Result<VerifiedStreams> {
    let [graph, blobs, executor] = &envelope.components;
    if graph.directory.is_some()
        || blobs.directory.is_some()
        || (envelope.version < 3 && executor.directory.is_some())
    {
        return Err(corrupt());
    }
    let directory = generation_directory(&lease.cache, lease.key.as_str(), relative)?;
    let graph = verified_component(&directory, COMPONENT_NAMES[0], graph)?;
    let blobs = verified_component(&directory, COMPONENT_NAMES[1], blobs)?;
    let executor_bytes = executor.bytes;
    let executor = match &executor.directory {
        Some(name) if valid_cursor_directory(name) => {
            verified_component(&directory.open_child(name)?, COMPONENT_NAMES[2], executor)?
        }
        Some(_) => return Err(corrupt()),
        None => verified_component(&directory, COMPONENT_NAMES[2], executor)?,
    };
    Ok(VerifiedStreams {
        graph,
        blobs,
        executor,
        executor_bytes,
    })
}

pub(super) fn verified_component(
    directory: &HeldDirectory,
    name: &str,
    expected: &Component,
) -> Result<File> {
    if !crate::hashing::is_sha256_digest(&expected.sha256) {
        return Err(corrupt());
    }
    let mut file = directory.open_file(name)?;
    let before = file.metadata()?;
    if before.len() != expected.bytes {
        return Err(corrupt());
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; HASH_BUFFER_BYTES];
    let mut remaining = expected.bytes;
    while remaining > 0 {
        let capacity =
            usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| corrupt())?;
        let target = buffer.get_mut(..capacity).ok_or_else(corrupt)?;
        let count = file.read(target)?;
        if count == 0 {
            return Err(corrupt());
        }
        remaining -= u64::try_from(count).map_err(|_| corrupt())?;
        hasher.update(buffer.get(..count).ok_or_else(corrupt)?);
    }
    if file.read(buffer.get_mut(..1).ok_or_else(corrupt)?)? != 0 {
        return Err(corrupt());
    }
    let after = file.metadata()?;
    let named = directory.open_file(name)?.metadata()?;
    if !same_content_identity(&before, &after)
        || !same_content_identity(&after, &named)
        || l2_core::hex::encode_hex(&hasher.finalize()) != expected.sha256
    {
        return Err(corrupt());
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}
