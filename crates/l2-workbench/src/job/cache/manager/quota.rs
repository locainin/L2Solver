//! Cache disk-capacity planning, state-database quota enforcement, and execution reservations

use super::{
    core::{Cache, MAINTENANCE_BYTES, StateRecord},
    sql::{
        LruRow, active_checkpoint_in, current_entry_record, next_lru_batch, nonnegative,
        required_state_bytes, used_state_bytes,
    },
};
use crate::job::{
    MemoryBudget,
    cache::{
        database,
        error::{CacheError, Result},
        filesystem::LockGuard,
        key::StageKey,
        memory,
        model::CheckpointStatus,
        retired,
    },
};
use rusqlite::{Transaction, TransactionBehavior, params};

struct CapacityPlan {
    base_bytes: u64,
    incoming_bytes: u64,
}

impl Cache {
    pub(in crate::job::cache) fn reserve_capacity(
        &self,
        key: &StageKey,
        incoming_bytes: u64,
        budget: Option<&MemoryBudget>,
    ) -> Result<LockGuard> {
        let quota_lock = self.inner.quota_lock()?;
        let _memory = memory::reserve(budget, MAINTENANCE_BYTES)?;
        self.inner.check_locations()?;
        if incoming_bytes > self.inner.max_bytes {
            return Err(CacheError::QuotaExceeded {
                limit_bytes: self.inner.max_bytes,
                required_bytes: incoming_bytes,
            });
        }

        let plan = self.capacity_plan(key, incoming_bytes)?;
        self.remove_capacity_candidates(key, &plan)?;
        Ok(quota_lock)
    }

    // The quota lock prevents new pins while state pressure evicts old records
    pub(in crate::job::cache) fn reserve_state(
        &self,
        key: &StageKey,
        incoming: usize,
        record: StateRecord,
    ) -> Result<()> {
        let limit = self
            .inner
            .state_root
            .database_limit()
            .ok_or(CacheError::CorruptDatabase)?;
        let incoming = u64::try_from(incoming).map_err(|_| CacheError::SizeOverflow)?;
        let mut reader = database::open_connection(&self.inner.state_root)?;
        let snapshot = reader.transaction()?;
        let (page_size, required) = required_state_bytes(&snapshot, key, incoming, record)?;
        if required > limit {
            return Err(CacheError::QuotaExceeded {
                limit_bytes: limit,
                required_bytes: required,
            });
        }
        let fits = used_state_bytes(&snapshot, page_size)?
            .checked_add(required)
            .ok_or(CacheError::SizeOverflow)?
            <= limit;
        snapshot.commit()?;
        if fits {
            return Ok(());
        }
        drop(reader);
        // Keep candidate deletions inside one write transaction so denial can roll them all back
        let mut connection = database::open_writer(&self.inner.state_root)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let retired = self.reserve_state_in_transaction(&transaction, key, incoming, record)?;
        transaction.commit()?;
        drop(connection);
        if retired {
            self.cleanup_retired_generations()?;
        }
        Ok(())
    }

    pub(super) fn reserve_state_in_transaction(
        &self,
        transaction: &Transaction<'_>,
        key: &StageKey,
        incoming: u64,
        record: StateRecord,
    ) -> Result<bool> {
        let limit = self
            .inner
            .state_root
            .database_limit()
            .ok_or(CacheError::CorruptDatabase)?;
        let (page_size, required) = required_state_bytes(transaction, key, incoming, record)?;
        if required > limit {
            return Err(CacheError::QuotaExceeded {
                limit_bytes: limit,
                required_bytes: required,
            });
        }
        let mut cursor = None;
        let mut retired = false;
        loop {
            let used = used_state_bytes(transaction, page_size)?;
            let total = used.checked_add(required).ok_or(CacheError::SizeOverflow)?;
            if total <= limit {
                return Ok(retired);
            }
            // Keep all candidate deletions reversible until the full request fits
            let removed = transaction.execute(
                "DELETE FROM checkpoints WHERE key IN (SELECT key FROM checkpoints c WHERE status=?1 AND key<>?2 AND NOT EXISTS(SELECT 1 FROM executions e WHERE e.key=c.key) ORDER BY updated_ns,key LIMIT 16)",
                params![CheckpointStatus::Complete.to_database(), key.as_str()],
            )?;
            if removed != 0 {
                continue;
            }
            if !self.retire_state_candidate(transaction, key, &mut cursor)? {
                return Err(CacheError::QuotaExceeded {
                    limit_bytes: limit,
                    required_bytes: total,
                });
            }
            retired = true;
        }
    }

    fn retire_state_candidate(
        &self,
        transaction: &Transaction<'_>,
        key: &StageKey,
        cursor: &mut Option<LruRow>,
    ) -> Result<bool> {
        loop {
            let batch = next_lru_batch(transaction, cursor.as_ref())?;
            if batch.is_empty() {
                return Ok(false);
            }
            for row in batch {
                if row.key != key.as_str()
                    && !active_checkpoint_in(transaction, &row.key)?
                    && let Some(lock) = self.inner.try_lock_key(&row.key)?
                {
                    let (path, bytes) = current_entry_record(transaction, &row.key)?
                        .ok_or(CacheError::CorruptDatabase)?;
                    retired::record(transaction, &self.inner.entries, &row.key, &path, bytes)?;
                    if transaction
                        .prepare_cached("DELETE FROM entries WHERE key=?1")?
                        .execute([&row.key])?
                        != 1
                    {
                        return Err(CacheError::CorruptDatabase);
                    }
                    drop(lock);
                    *cursor = Some(row);
                    return Ok(true);
                }
                *cursor = Some(row);
            }
        }
    }

    pub(in crate::job::cache) fn reserve_execution_capacity(
        &self,
        key: &StageKey,
        token: &str,
        incoming_bytes: u64,
    ) -> Result<()> {
        self.reserve_execution(key, token, incoming_bytes, true)
    }

    pub(in crate::job::cache) fn reserve_execution_spare(
        &self,
        key: &StageKey,
        token: &str,
        incoming_bytes: u64,
    ) -> Result<()> {
        self.reserve_execution(key, token, incoming_bytes, false)
    }

    fn reserve_execution(
        &self,
        key: &StageKey,
        token: &str,
        incoming_bytes: u64,
        evict: bool,
    ) -> Result<()> {
        let _quota_lock = self.inner.quota_lock()?;
        let _memory = self.maintenance_charge()?;
        self.inner.check_locations()?;
        // Speculative reservation credit never causes an unrelated result to be evicted
        if evict {
            let plan = self.capacity_plan(key, incoming_bytes)?;
            self.remove_capacity_candidates(key, &plan)?;
        } else {
            let required_bytes = self
                .stats()?
                .entry_bytes
                .checked_add(incoming_bytes)
                .ok_or(CacheError::SizeOverflow)?;
            if required_bytes > self.inner.max_bytes {
                return Err(CacheError::QuotaExceeded {
                    limit_bytes: self.inner.max_bytes,
                    required_bytes,
                });
            }
        }
        let connection = database::open_writer(&self.inner.state_root)?;
        let changed = connection.execute(
            "INSERT INTO execution_reservations (token, key, bytes) VALUES (?1, ?2, ?3)
             ON CONFLICT(token) DO UPDATE SET bytes = execution_reservations.bytes + excluded.bytes
             WHERE execution_reservations.key = excluded.key
                 AND execution_reservations.bytes <= 9223372036854775807 - excluded.bytes",
            params![
                token,
                key.as_str(),
                i64::try_from(incoming_bytes).map_err(|_| CacheError::SizeOverflow)?
            ],
        )?;
        if changed != 1 {
            return Err(CacheError::SizeOverflow);
        }
        Ok(())
    }

    fn capacity_plan(&self, key: &StageKey, incoming_bytes: u64) -> Result<CapacityPlan> {
        let base_bytes = self.stats()?.entry_bytes;
        let mut required_bytes = base_bytes
            .checked_add(incoming_bytes)
            .ok_or(CacheError::SizeOverflow)?;
        if required_bytes > self.inner.max_bytes {
            let connection = database::open_connection(&self.inner.state_root)?;
            let mut cursor = None;
            'batches: loop {
                let batch = next_lru_batch(&connection, cursor.as_ref())?;
                if batch.is_empty() {
                    break;
                }
                for row in batch {
                    if row.key != key.as_str()
                        && let Some(lock) = self.inner.try_lock_key(&row.key)?
                    {
                        if !active_checkpoint_in(&connection, &row.key)? {
                            required_bytes = required_bytes
                                .checked_sub(row.bytes)
                                .ok_or(CacheError::CorruptDatabase)?;
                        }
                        drop(lock);
                    }
                    cursor = Some(row);
                    if required_bytes <= self.inner.max_bytes {
                        break 'batches;
                    }
                }
            }
        }
        if required_bytes > self.inner.max_bytes {
            return Err(CacheError::QuotaExceeded {
                limit_bytes: self.inner.max_bytes,
                required_bytes,
            });
        }
        Ok(CapacityPlan {
            base_bytes,
            incoming_bytes,
        })
    }

    fn remove_capacity_candidates(&self, key: &StageKey, plan: &CapacityPlan) -> Result<()> {
        let mut remaining = plan
            .base_bytes
            .checked_add(plan.incoming_bytes)
            .ok_or(CacheError::SizeOverflow)?;
        if remaining <= self.inner.max_bytes {
            return Ok(());
        }
        let mut connection = database::open_writer(&self.inner.state_root)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut cursor = None;
        while remaining > self.inner.max_bytes {
            let batch = next_lru_batch(&transaction, cursor.as_ref())?;
            if batch.is_empty() {
                return Err(CacheError::QuotaExceeded {
                    limit_bytes: self.inner.max_bytes,
                    required_bytes: remaining,
                });
            }
            for row in batch {
                if row.key != key.as_str()
                    && let Some(lock) = self.inner.try_lock_key(&row.key)?
                {
                    if !active_checkpoint_in(&transaction, &row.key)? {
                        let (path, stored_bytes) = current_entry_record(&transaction, &row.key)?
                            .ok_or(CacheError::CorruptDatabase)?;
                        let bytes = nonnegative(stored_bytes)?;
                        retired::record(
                            &transaction,
                            &self.inner.entries,
                            &row.key,
                            &path,
                            stored_bytes,
                        )?;
                        if transaction
                            .prepare_cached("DELETE FROM entries WHERE key = ?1")?
                            .execute([&row.key])?
                            == 1
                        {
                            remaining = remaining
                                .checked_sub(bytes)
                                .ok_or(CacheError::CorruptDatabase)?;
                        }
                    }
                    drop(lock);
                }
                cursor = Some(row);
                if remaining <= self.inner.max_bytes {
                    break;
                }
            }
        }
        // New key pins are barred by the quota gate until this atomic row change commits
        transaction.commit()?;
        drop(connection);
        self.cleanup_retired_generations()?;
        let required = self
            .stats()?
            .entry_bytes
            .checked_add(plan.incoming_bytes)
            .ok_or(CacheError::SizeOverflow)?;
        if required > self.inner.max_bytes {
            return Err(CacheError::QuotaExceeded {
                limit_bytes: self.inner.max_bytes,
                required_bytes: required,
            });
        }
        Ok(())
    }
}
