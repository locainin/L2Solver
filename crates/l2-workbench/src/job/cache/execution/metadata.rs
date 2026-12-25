//! Update bounded execution metadata without rewriting its immutable Case streams

use super::{
    CacheError, CheckpointStatus, Component, ENVELOPE_VERSION, EnvelopeRef,
    ExecutionCheckpointLimits, JOB_SNAPSHOT_VERSION, JobSnapshot, Lease, MemoryLease, Result,
    TransactionBehavior, database, encode_sized_envelope, load_validated_envelope, memory, now_ns,
    params,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Identity of one verified active execution revision and its immutable streams
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionGeneration {
    pub(super) relative_path: String,
    pub(super) components: [Component; 3],
    pub(super) envelope_digest: [u8; 32],
}

impl ExecutionGeneration {
    pub(super) fn new(relative_path: String, components: [Component; 3], envelope: &str) -> Self {
        Self {
            relative_path,
            components,
            envelope_digest: Sha256::digest(envelope.as_bytes()).into(),
        }
    }
}

impl Lease {
    /// Atomically replaces metadata and job progress for one verified generation
    ///
    /// The graph, blob and executor files remain unchanged. The caller must keep the metadata
    /// consistent with those files and must use a generation returned by `load_active` while
    /// holding this lease. A newer stream or metadata revision invalidates the supplied identity.
    /// A successful update advances the supplied identity to the newly committed revision.
    /// The metadata serializer is called twice and must produce a stable representation
    /// The caller accounts for any owned metadata built before this method is invoked
    ///
    /// # Errors
    /// Returns an error for a stale or corrupt generation, invalid snapshot, quota, memory,
    /// serialization, or database failure. The previous generation remains authoritative.
    pub fn update_active_metadata<T: Serialize + ?Sized>(
        &mut self,
        generation: &mut ExecutionGeneration,
        snapshot: &JobSnapshot,
        limits: ExecutionCheckpointLimits,
        metadata: &T,
    ) -> Result<()> {
        if !snapshot.is_valid_checkpoint() {
            return Err(CacheError::CorruptCheckpoint);
        }
        self.cache.inner.check_locations()?;
        let budget = self.cache.memory_budget();
        let previous = read_previous(self, generation, limits)?;
        let next_revision = previous
            .revision
            .checked_add(1)
            .ok_or(CacheError::SizeOverflow)?;
        let next = EnvelopeRef {
            version: ENVELOPE_VERSION,
            revision: next_revision,
            snapshot_version: JOB_SNAPSHOT_VERSION,
            snapshot,
            metadata,
            components: &generation.components,
        };
        let next_size = memory::json_size_bounded(&next, limits.max_metadata_bytes)?;
        let _new_memory = memory::reserve(budget, memory::checkpoint_charge(next_size)?)?;
        let next_json = encode_sized_envelope(&next, next_size)?;
        let snapshot_json = serde_json::to_string(snapshot)?;
        let new_total = previous
            .streams
            .checked_add(next_size)
            .ok_or(CacheError::SizeOverflow)?;
        // Hold the quota lock until the replacement and progress row commit together
        let _quota = if new_total > previous.total {
            self.cache
                .reserve_capacity(&self.key, new_total - previous.total, budget)?
        } else {
            self.cache.inner.quota_lock()?
        };
        let state_bytes = next_json
            .len()
            .checked_add(snapshot_json.len())
            .ok_or(CacheError::SizeOverflow)?;
        self.cache.reserve_state(
            &self.key,
            state_bytes,
            super::super::manager::StateRecord::Execution,
        )?;
        commit_metadata(
            self,
            &previous,
            new_total,
            &next_json,
            &snapshot_json,
            Change::Metadata,
        )?;
        generation.envelope_digest = Sha256::digest(next_json.as_bytes()).into();
        Ok(())
    }
}

pub(super) struct PreviousEnvelope {
    pub(super) path: String,
    pub(super) json: String,
    pub(super) recorded_bytes: i64,
    pub(super) streams: u64,
    pub(super) total: u64,
    pub(super) revision: u64,
    _memory: Option<MemoryLease>,
}

pub(super) fn read_previous(
    lease: &Lease,
    generation: &ExecutionGeneration,
    limits: ExecutionCheckpointLimits,
) -> Result<PreviousEnvelope> {
    let mut connection = database::open_connection(&lease.cache.inner.state_root)?;
    let transaction = connection.transaction()?;
    let loaded = load_validated_envelope(
        &transaction,
        lease.key.as_str(),
        limits,
        lease.cache.memory_budget(),
        false,
        || CacheError::CorruptCheckpoint,
    )?
    .ok_or(CacheError::CorruptCheckpoint)?;
    if <[u8; 32]>::from(Sha256::digest(loaded.json.as_bytes())) != generation.envelope_digest
        || loaded.relative != generation.relative_path
        || loaded.envelope.components != generation.components
    {
        return Err(CacheError::CorruptCheckpoint);
    }
    drop(loaded.envelope);
    drop(loaded.retained);
    transaction.commit()?;
    drop(connection);
    let _ = (loaded.envelope_size, loaded.path_len);
    Ok(PreviousEnvelope {
        path: loaded.relative,
        json: loaded.json,
        recorded_bytes: loaded.recorded_bytes,
        streams: loaded.streams,
        total: loaded.total,
        revision: loaded.revision,
        _memory: loaded.transient,
    })
}

#[derive(Clone, Copy)]
pub(super) enum Change<'a> {
    Metadata,
    Executor {
        incoming_token: &'a str,
        retired_token: &'a str,
        retired_bytes: u64,
    },
}

pub(super) fn commit_metadata(
    lease: &Lease,
    previous: &PreviousEnvelope,
    new_total: u64,
    next_json: &str,
    snapshot_json: &str,
    change: Change<'_>,
) -> Result<()> {
    let mut connection = database::open_writer(&lease.cache.inner.state_root)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let updated = transaction.execute(
            "UPDATE executions SET envelope_json = ?1, bytes = ?2 WHERE key = ?3 AND relative_path = ?4 AND envelope_json = ?5 AND bytes = ?6",
            params![next_json, i64::try_from(new_total).map_err(|_| CacheError::SizeOverflow)?, lease.key.as_str(), previous.path, previous.json, previous.recorded_bytes],
        )?;
    if updated != 1 {
        return Err(CacheError::CorruptCheckpoint);
    }
    let updated = transaction.execute(
            "UPDATE checkpoints SET snapshot_version = ?1, snapshot_json = ?2, updated_ns = ?3 WHERE key = ?4 AND status = ?5",
            params![i64::from(JOB_SNAPSHOT_VERSION), snapshot_json, now_ns(), lease.key.as_str(), CheckpointStatus::Active.to_database()],
        )?;
    if updated != 1 {
        return Err(CacheError::CorruptCheckpoint);
    }
    if let Change::Executor {
        incoming_token,
        retired_token,
        retired_bytes,
    } = change
    {
        // Displaced files remain counted until their removal is durable
        transaction.execute(
            "INSERT INTO execution_reservations(token, key, bytes) VALUES (?1, ?2, ?3)",
            params![
                retired_token,
                lease.key.as_str(),
                i64::try_from(retired_bytes).map_err(|_| CacheError::SizeOverflow)?
            ],
        )?;
        if transaction.execute(
            "DELETE FROM execution_reservations WHERE token = ?1 AND key = ?2",
            params![incoming_token, lease.key.as_str()],
        )? != 1
        {
            return Err(CacheError::CorruptCheckpoint);
        }
    }
    transaction.commit()?;
    Ok(())
}
