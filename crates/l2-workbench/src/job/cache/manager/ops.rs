//! Public cache lookup, lease, checkpoint, stats, prune, clear, and WAL operations

use super::{
    core::{Cache, StateRecord},
    sql::{column_length, entry_lengths, nonnegative, now_ns},
};
use crate::job::{
    JobSnapshot,
    cache::{
        database,
        entry::{CacheEntry, EntryRecord, Lease, read_entry},
        error::{CacheError, Result},
        filesystem::HeldDirectory,
        key::StageKey,
        memory,
        model::{
            CacheReadPolicy, CacheStats, Checkpoint, CheckpointStatus, JOB_SNAPSHOT_VERSION,
            PruneReport, StageStatus, supports_job_snapshot_version,
        },
        retired,
    },
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::{fs, io, path::PathBuf, time::Duration};
use tempfile::Builder;

impl Cache {
    /// Looks up a validated entry while holding a shared OS file lock
    ///
    /// Complete-only lookups never expose partial results, so an incomplete search cannot be
    /// replayed as a complete negative result
    /// A concurrent `SQLite` writer may prevent this hit from refreshing its LRU position
    ///
    /// # Errors
    /// Returns an error when a writer holds the key, a path was replaced, or the entry is corrupt
    pub fn lookup(&self, key: &StageKey, policy: CacheReadPolicy) -> Result<Option<CacheEntry>> {
        key.validate()?;
        self.inner.check_locations()?;
        let lock = self.inner.lock(key, false)?;
        // The database snapshot and OS lock keep lengths and their row contents consistent
        let budget = self.memory_budget();
        let mut connection = database::open_connection(&self.inner.state_root)?;
        let transaction = connection.transaction()?;
        let header = transaction
            .query_row(
                "SELECT rowid, status FROM entries WHERE key = ?1",
                [key.as_str()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        let Some((rowid, status_value)) = header else {
            return Ok(None);
        };
        let status = StageStatus::from_database(status_value)
            .ok_or_else(|| CacheError::CorruptEntry("entry status is invalid".to_owned()))?;
        if status == StageStatus::Partial && policy == CacheReadPolicy::CompleteOnly {
            return Ok(None);
        }
        // Reserve before fetching any column into a Rust String or decoding either JSON value
        let (retained, transient) = if budget.is_some() {
            let lengths = entry_lengths(&transaction, rowid)?;
            (
                memory::reserve(budget, memory::metadata_charge(lengths.metadata)?)?,
                memory::reserve(
                    budget,
                    memory::lookup_transient_charge(
                        lengths.metadata,
                        lengths.manifest,
                        lengths.stage,
                        lengths.path,
                    )?,
                )?,
            )
        } else {
            (None, None)
        };
        let record = transaction.query_row(
            "SELECT stage, relative_path, metadata_json, manifest_json, bytes FROM entries WHERE rowid = ?1",
            [rowid],
            |row| {
                Ok(EntryRecord {
                    stage: row.get(0)?,
                    status,
                    relative_path: row.get(1)?,
                    metadata_json: row.get(2)?,
                    manifest_json: row.get(3)?,
                    bytes: row.get(4)?,
                })
            },
        )?;
        let entry = read_entry(
            &self.inner.cache_root,
            &self.inner.entries,
            key,
            &record,
            lock,
            retained,
        )?;
        drop(record);
        drop(transient);
        transaction.commit()?;
        // Recency is optional once the entry and its files have been validated
        drop(connection);
        self.refresh_entry_recency(key)?;
        Ok(Some(entry))
    }

    fn refresh_entry_recency(&self, key: &StageKey) -> Result<()> {
        let connection = match database::try_open_writer(&self.inner.state_root) {
            Ok(connection) => connection,
            Err(error) if unavailable_recency(&error) => {
                self.inner.check_locations()?;
                database::check_sidecars(&self.inner.state_root)?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        connection.busy_timeout(Duration::ZERO)?;
        match connection.execute(
            "UPDATE entries SET accessed_ns = MAX(?1, accessed_ns + 1) WHERE key = ?2",
            params![now_ns(), key.as_str()],
        ) {
            Ok(_) => Ok(()),
            // Write pressure cannot invalidate the already checked and pinned entry
            Err(error) if unavailable_recency_sqlite(&error) => {
                self.inner.check_locations()?;
                database::check_sidecars(&self.inner.state_root)?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Reserves an exclusive work directory for one stage key
    ///
    /// The returned lease keeps a file descriptor lock open for its full lifetime. A competing
    /// writer or reader gets [`CacheError::LockBusy`] instead of observing changing files
    ///
    /// # Errors
    /// Returns an error when another operation holds the key or the managed directory is unsafe
    pub fn lease(&self, key: &StageKey) -> Result<Lease> {
        key.validate()?;
        self.inner.check_locations()?;
        let lock = self.inner.lock(key, true)?;
        {
            let _quota_lock = self.inner.quota_lock()?;
            let _memory = self.maintenance_charge()?;
            self.clear_stale_execution(key.as_str())?;
            retired::cleanup_key(&self.inner, key.as_str())?;
        }
        let _memory = self.maintenance_charge()?;
        let staging_key = self.inner.staging.open_child_or_create(key.as_str())?;
        // Active execution data lives in committed generations, not private staging
        clean_staging_directory(&staging_key)?;
        let (staging_path, name) = create_staging_directory(&staging_key)?;
        let directory = match staging_key.open_child(&name) {
            Ok(directory) => directory,
            Err(error) => {
                let _ = fs::remove_dir_all(&staging_path);
                return Err(error);
            }
        };
        Ok(Lease::new(
            self.clone(),
            key.clone(),
            lock,
            staging_path,
            directory,
        ))
    }

    /// Saves the canonical job snapshot with full `SQLite` synchronization
    ///
    /// Active checkpoints protect their associated stage entry from LRU pruning and clearing
    /// After commit, cleanup is best effort; unremoved generation bytes remain charged
    ///
    /// # Errors
    /// Returns an error when the key is locked by a writer or the durable database write fails
    pub fn write_checkpoint(
        &self,
        key: &StageKey,
        snapshot: &JobSnapshot,
        status: CheckpointStatus,
    ) -> Result<()> {
        key.validate()?;
        self.inner.check_locations()?;
        // Shared ownership prevents pruning until the full-synchronous checkpoint commits
        let _pin = self.inner.lock(key, false)?;
        let encoded = self.encode_checkpoint(snapshot)?;
        let _quota = self.inner.quota_lock()?;
        let mut connection = database::open_writer(&self.inner.state_root)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Keep reclaimed records until the new checkpoint commits with them
        let retired = self.reserve_state_in_transaction(
            &transaction,
            key,
            u64::try_from(encoded.0.len()).map_err(|_| CacheError::SizeOverflow)?,
            StateRecord::Checkpoint,
        )?;
        transaction.execute(
            "INSERT INTO checkpoints (key, status, snapshot_version, snapshot_json, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(key) DO UPDATE SET
                 status = excluded.status,
                 snapshot_version = excluded.snapshot_version,
                 snapshot_json = excluded.snapshot_json,
                 updated_ns = excluded.updated_ns",
            params![
                key.as_str(),
                status.to_database(),
                i64::from(JOB_SNAPSHOT_VERSION),
                encoded.0.as_str(),
                now_ns(),
            ],
        )?;
        transaction.commit()?;
        drop(connection);
        drop(encoded);
        if retired {
            // Cleanup failure cannot undo the checkpoint or release retained quota
            let _ = self.cleanup_retired_generations();
        }
        Ok(())
    }

    /// Reads a durable snapshot together with its stable key and saved status
    ///
    /// The cache charges serialized input and decoding while reading. The returned snapshot and
    /// any later clones belong to the caller and are outside this temporary cache charge
    ///
    /// # Errors
    /// Returns an error when the row is corrupt or cannot be decoded as a job snapshot
    pub fn read_checkpoint(&self, key: &StageKey) -> Result<Option<Checkpoint>> {
        key.validate()?;
        self.inner.check_locations()?;
        let budget = self.memory_budget();
        let mut connection = database::open_connection(&self.inner.state_root)?;
        let transaction = connection.transaction()?;
        let header = transaction
            .query_row(
                "SELECT rowid, status, snapshot_version FROM checkpoints WHERE key = ?1",
                [key.as_str()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((rowid, status, version)) = header else {
            return Ok(None);
        };
        let snapshot_version = u32::try_from(version).map_err(|_| CacheError::CorruptCheckpoint)?;
        if !supports_job_snapshot_version(snapshot_version) {
            return Err(CacheError::CorruptCheckpoint);
        }
        let status =
            CheckpointStatus::from_database(status).ok_or(CacheError::CorruptCheckpoint)?;
        let charge = if budget.is_some() {
            let size = column_length(&transaction, "checkpoints", "snapshot_json", rowid)?;
            memory::reserve(budget, memory::checkpoint_charge(size)?)?
        } else {
            None
        };
        let snapshot_json: String = transaction.query_row(
            "SELECT snapshot_json FROM checkpoints WHERE rowid = ?1",
            [rowid],
            |row| row.get(0),
        )?;
        transaction.commit()?;
        let snapshot: JobSnapshot =
            serde_json::from_str(&snapshot_json).map_err(|_| CacheError::CorruptCheckpoint)?;
        if !snapshot.is_valid_checkpoint() {
            return Err(CacheError::CorruptCheckpoint);
        }
        drop(snapshot_json);
        // The returned snapshot and its clones are owned and accounted for by the caller
        drop(charge);
        Ok(Some(Checkpoint {
            key: key.clone(),
            status,
            snapshot_version,
            snapshot,
        }))
    }

    /// Reports indexed entry usage, checkpoints, and bytes retained above the configured limit
    ///
    /// # Errors
    /// Returns an error when `SQLite` cannot read the cache index
    pub fn stats(&self) -> Result<CacheStats> {
        self.inner.check_locations()?;
        let connection = database::open_connection(&self.inner.state_root)?;
        let (entries, bytes, checkpoints): (i64, i64, i64) = connection.query_row(
            "SELECT
                 (SELECT count(*) FROM entries),
                 (SELECT COALESCE(sum(bytes), 0) FROM (
                    SELECT bytes FROM entries UNION ALL SELECT bytes FROM executions
                    UNION ALL SELECT bytes FROM execution_reservations
                    UNION ALL SELECT bytes FROM retired_generations)),
                 (SELECT count(*) FROM checkpoints)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let entry_bytes = nonnegative(bytes)?;
        Ok(CacheStats {
            entries: nonnegative(entries)?,
            entry_bytes,
            over_limit_bytes: entry_bytes.saturating_sub(self.inner.max_bytes),
            checkpoints: nonnegative(checkpoints)?,
            state_bytes: database::state_bytes(&self.inner.state_root)?,
            state_limit_bytes: database::state_limit(&self.inner.state_root)?,
        })
    }

    /// Removes least-recently-used unpinned entries until the configured size is met
    ///
    /// Active OS leases and active durable checkpoints keep their entries in place. A remaining
    /// overage is available through [`CacheStats::over_limit_bytes`]
    ///
    /// # Errors
    /// Returns an error when the index or entry directories cannot be updated safely
    pub fn prune(&self) -> Result<PruneReport> {
        self.evict(Some(self.inner.max_bytes))
    }

    /// Removes all entries that are not held by a lease or active checkpoint
    ///
    /// Completed checkpoints are removed. Active checkpoints and their pinned entries remain
    ///
    /// # Errors
    /// Returns an error when the index or entry directories cannot be updated safely
    pub fn clear(&self) -> Result<PruneReport> {
        let mut report = self.evict(None)?;
        let mut connection = database::open_writer(&self.inner.state_root)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM checkpoints WHERE status = ?1",
            [CheckpointStatus::Complete.to_database()],
        )?;
        transaction.commit()?;
        report.remaining_bytes = self.stats()?.entry_bytes;
        Ok(report)
    }

    /// Runs a passive WAL checkpoint without blocking readers
    ///
    /// `SQLite` will leave frames that another connection is reading in the write-ahead log
    ///
    /// # Errors
    /// Returns an error when `SQLite` cannot checkpoint the cache database
    pub fn checkpoint_wal(&self) -> Result<()> {
        self.inner.check_locations()?;
        database::checkpoint_wal(&self.inner.state_root)
    }
}

fn unavailable_recency(error: &CacheError) -> bool {
    match error {
        CacheError::LockBusy | CacheError::CacheBusy | CacheError::QuotaExceeded { .. } => true,
        CacheError::Io(error) => error.kind() == io::ErrorKind::StorageFull,
        CacheError::Database(error) => error
            .downcast_ref::<rusqlite::Error>()
            .is_some_and(unavailable_recency_sqlite),
        _ => false,
    }
}

const fn unavailable_recency_sqlite(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::SqliteFailure(code, _) if matches!(
        code.code,
        rusqlite::ErrorCode::DatabaseBusy
            | rusqlite::ErrorCode::DatabaseLocked
            | rusqlite::ErrorCode::DiskFull
            | rusqlite::ErrorCode::OperationInterrupted
    ) || code.extended_code == rusqlite::ffi::SQLITE_IOERR_WRITE)
}

pub(super) fn clean_staging_directory(directory: &HeldDirectory) -> Result<()> {
    directory.check_location()?;
    for entry in fs::read_dir(directory.path())? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(CacheError::UnsafePath(
                "managed staging directory contains an unsafe item",
            ));
        }
        fs::remove_dir_all(entry.path())?;
    }
    Ok(())
}

fn create_staging_directory(directory: &HeldDirectory) -> Result<(PathBuf, String)> {
    let staging = Builder::new()
        .prefix("lease-")
        .tempdir_in(directory.path())?;
    let name = staging
        .path()
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or(CacheError::UnsafePath(
            "managed work directory name is invalid",
        ))?
        .to_owned();
    let path = staging.keep();
    Ok((path, name))
}
