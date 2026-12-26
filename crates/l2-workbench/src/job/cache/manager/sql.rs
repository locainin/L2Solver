//! Bounded `SQLite` queries, length probes, LRU pagination, and timestamp helpers

use super::core::StateRecord;
use crate::{
    hashing::is_sha256_digest,
    job::cache::{
        error::{CacheError, Result},
        filesystem::HeldDirectory,
        key::StageKey,
        manifest::{MAX_RELATIVE_PATH_BYTES, safe_entry_path},
        model::CheckpointStatus,
    },
};
use rusqlite::{Connection, params};
use std::time::{SystemTime, UNIX_EPOCH};

const LRU_BATCH_SIZE: usize = 64;

pub(super) struct LruRow {
    pub(super) accessed_ns: i64,
    pub(super) created_ns: i64,
    pub(super) key: String,
    pub(super) bytes: u64,
}

#[derive(Clone, Copy)]
pub(super) enum MaintenanceKeys {
    Reservations,
    Retired,
}

pub(super) struct EntryLengths {
    pub(super) stage: u64,
    pub(super) path: u64,
    pub(super) metadata: u64,
    pub(super) manifest: u64,
}

fn previous_state_bytes(
    connection: &Connection,
    key: &StageKey,
    record: StateRecord,
) -> Result<u64> {
    let query = match record {
        StateRecord::Stage => {
            "SELECT COALESCE((SELECT length(CAST(metadata_json AS BLOB)) + length(CAST(manifest_json AS BLOB)) FROM entries WHERE key=?1), 0)"
        }
        StateRecord::Checkpoint => {
            "SELECT COALESCE((SELECT length(CAST(snapshot_json AS BLOB)) FROM checkpoints WHERE key=?1), 0)"
        }
        StateRecord::Execution => {
            "SELECT COALESCE((SELECT length(CAST(snapshot_json AS BLOB)) FROM checkpoints WHERE key=?1), 0) + COALESCE((SELECT length(CAST(envelope_json AS BLOB)) FROM executions WHERE key=?1), 0)"
        }
    };
    connection
        .query_row(query, [key.as_str()], |row| row.get(0))
        .map_err(Into::into)
}

pub(super) fn used_state_bytes(connection: &Connection, page_size: u64) -> Result<u64> {
    let pages: u64 = connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
    let free: u64 = connection.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
    pages
        .checked_sub(free)
        .and_then(|pages| pages.checked_mul(page_size))
        .ok_or(CacheError::CorruptDatabase)
}

pub(super) fn required_state_bytes(
    connection: &Connection,
    key: &StageKey,
    incoming: u64,
    record: StateRecord,
) -> Result<(u64, u64)> {
    let previous = previous_state_bytes(connection, key, record)?;
    let page_size: u64 = connection.pragma_query_value(None, "page_size", |row| row.get(0))?;
    let padding = page_size.checked_mul(8).ok_or(CacheError::SizeOverflow)?;
    let required = incoming
        .saturating_sub(previous)
        .checked_add(padding)
        .ok_or(CacheError::SizeOverflow)?;
    Ok((page_size, required))
}

pub(super) fn next_maintenance_key(
    connection: &Connection,
    source: MaintenanceKeys,
    cursor: Option<&str>,
) -> Result<Option<String>> {
    let query = match (source, cursor.is_some()) {
        (MaintenanceKeys::Reservations, false) => {
            "SELECT key FROM execution_reservations ORDER BY key LIMIT 1"
        }
        (MaintenanceKeys::Reservations, true) => {
            "SELECT key FROM execution_reservations WHERE key > ?1 ORDER BY key LIMIT 1"
        }
        (MaintenanceKeys::Retired, false) => {
            "SELECT key FROM retired_generations ORDER BY key LIMIT 1"
        }
        (MaintenanceKeys::Retired, true) => {
            "SELECT key FROM retired_generations WHERE key > ?1 ORDER BY key LIMIT 1"
        }
    };
    let mut statement = connection.prepare_cached(query)?;
    let mut rows = if let Some(cursor) = cursor {
        statement.query([cursor])?
    } else {
        statement.query([])?
    };
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let key = row
        .get_ref(0)?
        .as_str()
        .map_err(|_| CacheError::CorruptDatabase)?;
    if !is_sha256_digest(key) {
        return Err(CacheError::CorruptDatabase);
    }
    Ok(Some(key.to_owned()))
}

pub(super) fn validate_references(
    connection: &Connection,
    entries: &HeldDirectory,
    key: &str,
) -> Result<()> {
    let mut statement = connection.prepare_cached(
        "SELECT relative_path FROM entries WHERE key = ?1 UNION ALL
         SELECT relative_path FROM executions WHERE key = ?1 UNION ALL
         SELECT relative_path FROM retired_generations WHERE key = ?1",
    )?;
    let mut rows = statement.query([key])?;
    while let Some(row) = rows.next()? {
        let relative = row
            .get_ref(0)?
            .as_str()
            .map_err(|_| CacheError::CorruptDatabase)?;
        if relative.len() > MAX_RELATIVE_PATH_BYTES {
            return Err(CacheError::CorruptEntry(
                "entry path is too long".to_owned(),
            ));
        }
        safe_entry_path(entries.path(), key, relative)?;
    }
    Ok(())
}

pub(in crate::job::cache) fn is_referenced(
    connection: &Connection,
    key: &str,
    relative: &str,
) -> Result<bool> {
    connection
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM entries WHERE key = ?1 AND relative_path = ?2)
            OR EXISTS(SELECT 1 FROM executions WHERE key = ?1 AND relative_path = ?2)
            OR EXISTS(SELECT 1 FROM retired_generations WHERE key = ?1 AND relative_path = ?2)",
        )?
        .query_row(params![key, relative], |row| row.get(0))
        .map_err(Into::into)
}

pub(super) fn current_entry_record(
    connection: &Connection,
    key: &str,
) -> Result<Option<(String, i64)>> {
    let mut statement =
        connection.prepare_cached("SELECT relative_path, bytes FROM entries WHERE key = ?1")?;
    let mut rows = statement.query([key])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let path = row
        .get_ref(0)?
        .as_str()
        .map_err(|_| CacheError::CorruptDatabase)?;
    if path.len() > MAX_RELATIVE_PATH_BYTES {
        return Err(CacheError::CorruptEntry(
            "entry path is too long".to_owned(),
        ));
    }
    Ok(Some((path.to_owned(), row.get(1)?)))
}

pub(super) fn active_checkpoint_in(connection: &Connection, key: &str) -> Result<bool> {
    connection
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM checkpoints WHERE key = ?1 AND status = ?2)
            OR EXISTS(SELECT 1 FROM executions WHERE key = ?1)",
        )?
        .query_row(
            params![key, CheckpointStatus::Active.to_database()],
            |row| row.get(0),
        )
        .map_err(Into::into)
}

pub(super) fn next_lru_batch(
    connection: &Connection,
    cursor: Option<&LruRow>,
) -> Result<Vec<LruRow>> {
    let query = if cursor.is_some() {
        "SELECT accessed_ns, created_ns, key, bytes FROM entries
         WHERE (accessed_ns, created_ns, key) > (?1, ?2, ?3)
         ORDER BY accessed_ns, created_ns, key LIMIT 64"
    } else {
        "SELECT accessed_ns, created_ns, key, bytes FROM entries
         ORDER BY accessed_ns, created_ns, key LIMIT 64"
    };
    let mut statement = connection.prepare_cached(query)?;
    let mut rows = if let Some(cursor) = cursor {
        statement.query(params![cursor.accessed_ns, cursor.created_ns, cursor.key])?
    } else {
        statement.query([])?
    };
    let mut batch = Vec::with_capacity(LRU_BATCH_SIZE);
    while let Some(row) = rows.next()? {
        let key = row
            .get_ref(2)?
            .as_str()
            .map_err(|_| CacheError::CorruptDatabase)?;
        if !is_sha256_digest(key) {
            return Err(CacheError::CorruptDatabase);
        }
        batch.push(LruRow {
            accessed_ns: row.get(0)?,
            created_ns: row.get(1)?,
            key: key.to_owned(),
            bytes: nonnegative(row.get(3)?)?,
        });
    }
    Ok(batch)
}

pub(super) fn entry_lengths(connection: &Connection, rowid: i64) -> Result<EntryLengths> {
    Ok(EntryLengths {
        stage: column_length(connection, "entries", "stage", rowid)?,
        path: column_length(connection, "entries", "relative_path", rowid)?,
        metadata: column_length(connection, "entries", "metadata_json", rowid)?,
        manifest: column_length(connection, "entries", "manifest_json", rowid)?,
    })
}

pub(in crate::job::cache) fn column_length(
    connection: &Connection,
    table: &str,
    column: &str,
    rowid: i64,
) -> Result<u64> {
    // Incremental blob handles expose encoded length without materializing the column
    let blob = connection.blob_open("main", table, column, rowid, true)?;
    u64::try_from(blob.len()).map_err(|_| CacheError::SizeOverflow)
}

pub(super) fn nonnegative(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| CacheError::CorruptDatabase)
}

pub(in crate::job::cache) fn now_ns() -> i64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    i64::try_from(elapsed).unwrap_or(i64::MAX)
}
