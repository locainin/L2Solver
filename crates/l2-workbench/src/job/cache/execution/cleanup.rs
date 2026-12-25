//! Reclaim cursor files only after checking the committed execution reference

use super::{
    Cache, CacheError, Component, HASH_MEMORY_BYTES, HeldDirectory, OptionalExtension, Result,
    column_length, database, envelope_revision, generation_directory, memory,
    valid_cursor_directory, verified_component,
};
use std::{fs, io};

mod reader;

// Bounded streaming cleanup keeps an 8 KiB BufReader plus fixed-size decoded location fields
const STREAM_BUFFER_BYTES: usize = 8 * 1024;
const STREAM_READER_MEMORY_BYTES: u64 = 16 * 1024;

struct CursorReference {
    directory: HeldDirectory,
    executor: Component,
    _memory: Option<super::MemoryLease>,
}

fn read_reference(cache: &Cache, key: &str) -> Result<Option<CursorReference>> {
    let connection = database::open_connection(&cache.inner.state_root)?;
    let rowid = connection
        .query_row(
            "SELECT rowid FROM executions WHERE key = ?1",
            [key],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    let Some(rowid) = rowid else {
        return Ok(None);
    };
    let path_bytes = column_length(&connection, "executions", "relative_path", rowid)?;
    let _encoded_bytes = column_length(&connection, "executions", "envelope_json", rowid)?;
    if path_bytes == 0 || path_bytes > 256 {
        return Err(CacheError::CorruptCheckpoint);
    }
    // Streaming skips metadata without materializing envelope_json, so charge only bounded reader state
    let charge = STREAM_READER_MEMORY_BYTES
        .checked_add(path_bytes)
        .ok_or(CacheError::SizeOverflow)?;
    let admission = memory::reserve(cache.configured_memory_budget(), charge)?;
    let relative: String = connection.query_row(
        "SELECT relative_path FROM executions WHERE rowid = ?1",
        [rowid],
        |row| row.get(0),
    )?;
    // The incremental column reader skips metadata without materializing its JSON values
    let input = connection.blob_open("main", "executions", "envelope_json", rowid, true)?;
    let locations = reader::read(io::BufReader::with_capacity(STREAM_BUFFER_BYTES, input))
        .map_err(|_| CacheError::CorruptCheckpoint)?;
    let [graph, blobs, executor] = locations.components;
    if envelope_revision(locations.version, locations.revision).is_none()
        || graph.directory.is_some()
        || blobs.directory.is_some()
        || executor
            .directory
            .as_deref()
            .is_some_and(|name| locations.version < 3 || !valid_cursor_directory(name))
    {
        return Err(CacheError::CorruptCheckpoint);
    }
    Ok(Some(CursorReference {
        directory: generation_directory(cache, key, &relative)?,
        executor,
        _memory: admission,
    }))
}

pub(in crate::job::cache) fn cleanup_cursor_debris(cache: &Cache, key: &str) -> Result<()> {
    let Some(reference) = read_reference(cache, key)? else {
        return Ok(());
    };
    if let Some(current) = &reference.executor.directory
        && reference
            .directory
            .open_child(current)?
            .open_file("executor")?
            .metadata()?
            .len()
            != reference.executor.bytes
    {
        return Err(CacheError::CorruptCheckpoint);
    }
    let mut verified = None;
    let mut verify_current = || -> Result<()> {
        if verified.is_none() {
            // Verify the current cursor only when cleanup is about to discard older bytes
            let admission = memory::reserve(cache.configured_memory_budget(), HASH_MEMORY_BYTES)?;
            let file = match &reference.executor.directory {
                Some(name) => verified_component(
                    &reference.directory.open_child(name)?,
                    "executor",
                    &reference.executor,
                )?,
                None => verified_component(&reference.directory, "executor", &reference.executor)?,
            };
            verified = Some((file, admission));
        }
        Ok(())
    };
    if reference.executor.directory.is_some() {
        match reference.directory.open_file("executor") {
            Ok(_) => {
                verify_current()?;
                remove_optional_file(&reference.directory, "executor")?;
                reference.directory.sync()?;
            }
            Err(CacheError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    for item in fs::read_dir(reference.directory.path())? {
        let item = item?;
        let name = item.file_name();
        let name = name
            .to_str()
            .ok_or(CacheError::UnsafePath("cursor name is not UTF-8"))?;
        if name.starts_with("cursor-") && Some(name) != reference.executor.directory.as_deref() {
            if !valid_cursor_directory(name) {
                return Err(CacheError::UnsafePath("cursor directory name is invalid"));
            }
            verify_current()?;
            remove_cursor(&reference.directory, name)?;
        }
    }
    Ok(())
}

pub(super) fn remove_cursor(parent: &HeldDirectory, name: &str) -> Result<()> {
    let directory = parent.open_child(name)?;
    // Only the one managed file is removed; unexpected contents leave the charge in place
    remove_optional_file(&directory, "executor")?;
    directory.sync()?;
    parent.remove_empty_child(name)?;
    parent.sync()
}

fn remove_optional_file(directory: &HeldDirectory, name: &str) -> Result<()> {
    match directory.remove_file(name) {
        Ok(()) => Ok(()),
        Err(CacheError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::{
        Job, MemoryBudget,
        cache::{ExecutionCheckpointLimits, SourceIdentity, StageKey},
    };
    use serde_json::json;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn cleanup_reads_large_envelope_under_tight_streaming_memory_budget() -> Result<()> {
        let dir = tempdir()?;
        let cache_root = dir.path().join("cache");
        let state_root = dir.path().join("state");
        let cache = Cache::open_at(&cache_root, &state_root, 64 * 1024 * 1024)?;
        let key = StageKey::new(
            "cleanup-test",
            1,
            "alg",
            &json!({}),
            &SourceIdentity::from_sha256(crate::sha256(b"cleanup"))?,
            &[],
        )?;
        let mut lease = cache.lease(&key)?;
        let snapshot = Job::new("cleanup")
            .snapshot()
            .map_err(|_| CacheError::CorruptCheckpoint)?;
        let limits = ExecutionCheckpointLimits {
            max_encoded_bytes: 1024 * 1024,
            max_executor_bytes: 1024 * 1024,
            max_metadata_bytes: 512 * 1024,
        };
        let large_metadata = json!({ "padding": "x".repeat(128 * 1024) });
        lease.save_active(&snapshot, limits, |writer| {
            writer.graph.write_all(b"graph")?;
            writer.blobs.write_all(b"blobs")?;
            writer.executor.write_all(b"executor")?;
            Ok(large_metadata.clone())
        })?;
        drop(lease);
        drop(cache);

        // 96 KiB covers 64 KiB startup maintenance plus 16 KiB streaming cleanup,
        // while staying well below 2 * 128 KiB serialized envelope_json
        let tight = Cache::open_at_with_memory_budget(
            &cache_root,
            &state_root,
            64 * 1024 * 1024,
            MemoryBudget::new(96 * 1024),
        )?;
        cleanup_cursor_debris(&tight, key.as_str())?;
        Ok(())
    }
}
