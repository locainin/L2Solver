//! LRU entry eviction, retired generation cleanup, and stale staging/orphan recovery

use super::{
    core::Cache,
    ops::clean_staging_directory,
    sql::{
        MaintenanceKeys, active_checkpoint_in, current_entry_record, is_referenced, next_lru_batch,
        next_maintenance_key, nonnegative, validate_references,
    },
};
use crate::{
    hashing::is_sha256_digest,
    job::cache::{
        database,
        error::{CacheError, Result},
        execution,
        filesystem::HeldDirectory,
        manifest::safe_entry_path,
        model::{CheckpointStatus, PruneReport},
        retired,
    },
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::{fs, io};

impl Cache {
    pub(super) fn evict(&self, limit: Option<u64>) -> Result<PruneReport> {
        let _quota_lock = self.inner.quota_lock()?;
        let _memory = self.maintenance_charge()?;
        self.inner.check_locations()?;
        self.cleanup_stale_reservations()?;
        self.cleanup_retired_generations()?;
        self.cleanup_stale_staging()?;
        self.cleanup_orphan_generations()?;
        let mut remaining = self.stats()?.entry_bytes;
        let mut report = PruneReport::default();
        let connection = database::open_connection(&self.inner.state_root)?;
        let mut cursor = None;
        while limit.is_none_or(|limit| remaining > limit) {
            let batch = next_lru_batch(&connection, cursor.as_ref())?;
            if batch.is_empty() {
                break;
            }
            for row in batch {
                if active_checkpoint_in(&connection, &row.key)? {
                    report.skipped_checkpoints = report.skipped_checkpoints.saturating_add(1);
                } else {
                    self.evict_entry(&row.key, row.bytes, &mut remaining, &mut report)?;
                }
                cursor = Some(row);
                if limit.is_some_and(|limit| remaining <= limit) {
                    break;
                }
            }
        }
        report.remaining_bytes = self.stats()?.entry_bytes;
        Ok(report)
    }

    fn evict_entry(
        &self,
        key: &str,
        snapshot_bytes: u64,
        remaining: &mut u64,
        report: &mut PruneReport,
    ) -> Result<()> {
        let Some(lock) = self.inner.try_lock_key(key)? else {
            report.skipped_locked = report.skipped_locked.saturating_add(1);
            return Ok(());
        };
        let mut connection = database::open_writer(&self.inner.state_root)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Recheck the durable pin in the same transaction that removes the entry row
        let active: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM checkpoints WHERE key = ?1 AND status = ?2)
                    OR EXISTS(SELECT 1 FROM executions WHERE key = ?1)",
            params![key, CheckpointStatus::Active.to_database()],
            |row| row.get(0),
        )?;
        if active {
            report.skipped_checkpoints = report.skipped_checkpoints.saturating_add(1);
            let current_bytes = transaction
                .query_row("SELECT bytes FROM entries WHERE key = ?1", [key], |row| {
                    row.get::<_, i64>(0)
                })
                .optional()?;
            *remaining = match current_bytes {
                Some(bytes) => remaining
                    .saturating_sub(snapshot_bytes)
                    .checked_add(nonnegative(bytes)?)
                    .ok_or(CacheError::SizeOverflow)?,
                None => remaining.saturating_sub(snapshot_bytes),
            };
            return Ok(());
        }

        let current = current_entry_record(&transaction, key)?;
        let Some((relative_path, stored_bytes)) = current else {
            *remaining = remaining.saturating_sub(snapshot_bytes);
            return Ok(());
        };
        let bytes = nonnegative(stored_bytes)?;
        *remaining = remaining
            .saturating_sub(snapshot_bytes)
            .checked_add(bytes)
            .ok_or(CacheError::SizeOverflow)?;
        retired::record(
            &transaction,
            &self.inner.entries,
            key,
            &relative_path,
            stored_bytes,
        )?;
        transaction.execute("DELETE FROM entries WHERE key = ?1", [key])?;
        transaction.commit()?;
        drop(connection);
        retired::cleanup(&self.inner, key, &relative_path)?;
        *remaining = remaining.saturating_sub(bytes);
        report.removed_entries = report.removed_entries.saturating_add(1);
        report.removed_bytes = report.removed_bytes.saturating_add(bytes);
        drop(lock);
        Ok(())
    }

    pub(super) fn cleanup_retired_generations(&self) -> Result<()> {
        self.for_each_maintenance_key(MaintenanceKeys::Retired, |key| {
            retired::cleanup_key(&self.inner, key)
        })
    }

    fn cleanup_stale_reservations(&self) -> Result<()> {
        self.for_each_maintenance_key(MaintenanceKeys::Reservations, |key| {
            self.clear_stale_execution(key)
        })
    }

    fn for_each_maintenance_key(
        &self,
        source: MaintenanceKeys,
        mut action: impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let connection = database::open_connection(&self.inner.state_root)?;
        let mut cursor = None;
        while let Some(key) = next_maintenance_key(&connection, source, cursor.as_deref())? {
            if let Some(lock) = self.inner.try_lock_key(&key)? {
                action(&key)?;
                drop(lock);
            }
            cursor = Some(key);
        }
        Ok(())
    }

    pub(in crate::job::cache) fn clear_execution_debris(&self, key: &str) -> Result<()> {
        let _quota_lock = self.inner.quota_lock()?;
        let _memory = self.maintenance_charge()?;
        self.clear_stale_execution(key)?;
        retired::cleanup_key(&self.inner, key)
    }

    pub(super) fn clear_stale_execution(&self, key: &str) -> Result<()> {
        match self.inner.staging.open_child(key) {
            Ok(directory) => {
                let mut changed = false;
                for item in fs::read_dir(directory.path())? {
                    let item = item?;
                    let name = item.file_name();
                    let name = name
                        .to_str()
                        .ok_or(CacheError::UnsafePath("staging name is invalid"))?;
                    if !name.starts_with("active-") {
                        continue;
                    }
                    let metadata = fs::symlink_metadata(item.path())?;
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(CacheError::UnsafePath(
                            "checkpoint staging directory is unsafe",
                        ));
                    }
                    fs::remove_dir_all(item.path())?;
                    changed = true;
                }
                if changed {
                    directory.sync()?;
                }
            }
            Err(CacheError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let connection = database::open_connection(&self.inner.state_root)?;
        validate_references(&connection, &self.inner.entries, key)?;
        match self.inner.entries.open_child(key) {
            Ok(directory) => {
                let mut changed = false;
                for item in fs::read_dir(directory.path())? {
                    let item = item?;
                    let name = item.file_name();
                    let name = name
                        .to_str()
                        .ok_or(CacheError::UnsafePath("generation name is invalid"))?;
                    if !(name.starts_with("active-") || name.starts_with("lease-"))
                        || is_referenced(&connection, key, &format!("{key}/{name}"))?
                    {
                        continue;
                    }
                    let metadata = fs::symlink_metadata(item.path())?;
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(CacheError::UnsafePath("checkpoint generation is unsafe"));
                    }
                    fs::remove_dir_all(item.path())?;
                    changed = true;
                }
                if changed {
                    directory.sync()?;
                }
            }
            Err(CacheError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        drop(connection);
        execution::cleanup_cursor_debris(self, key)?;
        // Cursor files in a retired generation remain charged until that generation is removed
        let connection = database::open_writer(&self.inner.state_root)?;
        connection.execute(
            "DELETE FROM execution_reservations WHERE key = ?1 AND NOT EXISTS (
                 SELECT 1 FROM retired_generations
                 WHERE retired_generations.key = execution_reservations.key
                   AND (execution_reservations.token = retired_generations.relative_path
                        OR substr(execution_reservations.token, 1, length(retired_generations.relative_path) + 1)
                            = retired_generations.relative_path || '/')
             )",
            [key],
        )?;
        Ok(())
    }

    fn cleanup_stale_staging(&self) -> Result<()> {
        for entry in fs::read_dir(self.inner.staging.path())? {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(CacheError::UnsafePath(
                    "staging root contains an unsafe item",
                ));
            }
            let key = entry
                .file_name()
                .into_string()
                .map_err(|_| CacheError::UnsafePath("staging key is not valid UTF-8"))?;
            if !is_sha256_digest(&key) {
                continue;
            }
            let Some(lock) = self.inner.try_lock_key(&key)? else {
                continue;
            };
            self.clear_stale_execution(&key)?;
            let staging_key = self.inner.staging.open_child(&key)?;
            clean_staging_directory(&staging_key)?;
            let _ = fs::remove_dir(staging_key.path());
            drop(lock);
        }
        Ok(())
    }

    fn cleanup_orphan_generations(&self) -> Result<()> {
        for entry in fs::read_dir(self.inner.entries.path())? {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(CacheError::UnsafePath("entry root contains an unsafe item"));
            }
            let key = entry
                .file_name()
                .into_string()
                .map_err(|_| CacheError::UnsafePath("entry key is not valid UTF-8"))?;
            if !is_sha256_digest(&key) {
                return Err(CacheError::UnsafePath("entry key is invalid"));
            }
            let Some(lock) = self.inner.try_lock_key(&key)? else {
                continue;
            };
            let connection = database::open_connection(&self.inner.state_root)?;
            validate_references(&connection, &self.inner.entries, &key)?;
            let key_directory = self.inner.entries.open_child(&key)?;
            for generation in fs::read_dir(key_directory.path())? {
                let generation = generation?;
                let path = generation.path();
                let metadata = fs::symlink_metadata(&path)?;
                let name = generation
                    .file_name()
                    .into_string()
                    .map_err(|_| CacheError::UnsafePath("entry generation is not valid UTF-8"))?;
                if is_referenced(&connection, &key, &format!("{key}/{name}"))? {
                    continue;
                }
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    fs::remove_file(path)?;
                } else {
                    fs::remove_dir_all(path)?;
                }
            }
            let _ = fs::remove_dir(key_directory.path());
            drop(lock);
        }
        Ok(())
    }
}

pub(in crate::job::cache) fn remove_generation(
    entries: &HeldDirectory,
    key: &str,
    relative_path: &str,
) -> Result<()> {
    let path = safe_entry_path(entries.path(), key, relative_path)?;
    let entry_root = match entries.open_child(key) {
        Ok(root) => root,
        Err(CacheError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    entry_root.check_location()?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => fs::remove_file(&path)?,
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(&path)?,
        Ok(_) => fs::remove_file(&path)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    let _ = fs::remove_dir(entry_root.path());
    Ok(())
}
