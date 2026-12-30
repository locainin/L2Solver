//! SQLite snapshots for persistent jobs and Cases too large for the legacy stream codec

use super::{CODEC_SCRATCH_BYTES, Cancellation, Result};
use l2_workbench::{
    evidence::{Case, CaseSnapshotLimits, DiskGraph},
    job::{MemoryBudget, MemoryClass},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

pub const STORAGE_FORMAT: u32 = 2;
const NAME: &str = "case.sqlite";

fn private_directory(parent: &Path) -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("case-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(parent)
}

// Keep all creation, streaming and cleanup bound to the worker's private
// directory. Only SQLite needs a symlink-free name for the same directory
fn access_scratch<T>(
    scratch: &tempfile::TempDir,
    existing: Option<&File>,
    operation: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let directory = scratch.path();
    #[cfg(target_os = "linux")]
    if directory.starts_with("/proc/thread-self/fd") {
        use rustix::fs::{Mode, OFlags, open};
        use std::os::unix::fs::MetadataExt;

        let held = open(
            directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        let checked = crate::publish::checked_directory_path(&held)?;
        let result = operation(&checked)?;
        if crate::publish::checked_directory_path(&held)? != checked {
            return Err("checkpoint directory moved during SQLite access".into());
        }
        let original = std::fs::symlink_metadata(directory.join(NAME))?;
        let alias = std::fs::symlink_metadata(checked.join(NAME))?;
        let same_file = |metadata: &std::fs::Metadata| {
            metadata.is_file()
                && metadata.dev() == original.dev()
                && metadata.ino() == original.ino()
        };
        if !same_file(&alias)
            || existing
                .map(File::metadata)
                .transpose()?
                .as_ref()
                .is_some_and(|file| !same_file(file))
        {
            return Err("checkpoint file changed during SQLite access".into());
        }
        return Ok(result);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = existing;
    operation(directory)
}

pub fn save(directory: &Path, case: &Case, budget: Option<&MemoryBudget>) -> Result<()> {
    let _scratch = budget
        .map(|memory| memory.try_reserve(MemoryClass::Cache, CODEC_SCRATCH_BYTES))
        .transpose()?;
    let mut graph = DiskGraph::create(&directory.join(NAME))?;
    graph.transaction(|batch| batch.append_case(case))?;
    graph.verify()?;
    // Closing the last writer before the generation is hashed excludes transient journals
    Ok(())
}

pub fn open(directory: &Path) -> Result<DiskGraph> {
    Ok(DiskGraph::open(&directory.join(NAME))?)
}

// Restore into an independent mutable Case while the cache entry is pinned.
// The entry may be evicted as soon as this returns, so no live row borrows it
pub fn restore_native(
    directory: &Path,
    maximum: u64,
    memory: Option<&MemoryBudget>,
) -> Result<Case> {
    if crate::input::regular_no_follow(&directory.join(NAME))?
        .metadata()?
        .len()
        > maximum
    {
        return Err("native workspace graph exceeds the cache budget".into());
    }
    let _scratch = memory
        .map(|budget| budget.try_reserve(MemoryClass::Cache, CODEC_SCRATCH_BYTES))
        .transpose()?;
    Ok(open(directory)?.restore_case_with_paged_relationships(memory)?)
}

// SQLite needs random access. Only a closed database is streamed into the same
// generation as the executor cursor, preserving the existing atomic commit point
pub fn write_checkpoint(
    staging: &Path,
    graph: &mut dyn Write,
    case: &Case,
    limits: CaseSnapshotLimits,
    memory: Option<&MemoryBudget>,
    cancellation: &Cancellation<'_>,
) -> Result<u64> {
    let scratch = private_directory(staging)?;
    access_scratch(&scratch, None, |directory| save(directory, case, memory))?;
    let mut source = crate::input::regular_no_follow(&scratch.path().join(NAME))?;
    let bytes = source.metadata()?.len();
    let ceiling = limits.maximum_storage_bytes();
    if bytes > ceiling {
        return Err(format!(
            "workspace graph needs {bytes} bytes and exceeds the checkpoint limit of {ceiling} bytes"
        )
        .into());
    }
    let copied = io::copy(&mut source, &mut cancellation.wrap(graph))?;
    if copied != bytes {
        return Err("workspace graph size changed while sealing".into());
    }
    drop(source);
    scratch.close()?;
    Ok(bytes)
}

// Called only for a trusted recovery plan or its private worker handoff
// A file's storage format alone never grants extended relationship limits
pub fn read_workspace_checkpoint(
    staging: &Path,
    graph: &mut dyn Read,
    blobs: &mut dyn Read,
    bytes: u64,
    limits: CaseSnapshotLimits,
    memory: Option<&MemoryBudget>,
) -> Result<Case> {
    // The database contains every blob, so an extra pack would be ambiguous
    if bytes > limits.maximum_storage_bytes() || blobs.read(&mut [0])? != 0 {
        return Err("invalid workspace graph receipt".into());
    }
    let scratch = private_directory(staging)?;
    let mut file = File::create_new(scratch.path().join(NAME))?;
    let copied = io::copy(&mut graph.take(bytes), &mut file)?;
    if copied != bytes || graph.read(&mut [0])? != 0 {
        return Err("workspace graph length differs from receipt".into());
    }
    let _scratch = memory
        .map(|budget| budget.try_reserve(MemoryClass::Cache, CODEC_SCRATCH_BYTES))
        .transpose()?;
    let database = access_scratch(&scratch, Some(&file), open)?;
    drop(file);
    // Match fresh recovery. A 32-bit work ledger uses the legacy relationship bound
    if cfg!(target_pointer_width = "64") {
        return Ok(database.restore_workspace_case(memory, scratch)?);
    }
    let case = match memory {
        Some(budget) => database.restore_case_with_budget(budget)?,
        None => database.restore_case()?,
    };
    drop(database);
    scratch.close()?;
    Ok(case)
}

#[cfg(test)]
#[path = "../../tests/case_snapshot/database.rs"]
mod tests;
