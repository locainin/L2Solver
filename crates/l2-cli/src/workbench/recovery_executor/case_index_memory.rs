//! Admit Case-derived executor index entries before allocating them

use super::{RecoveryError, RecoveryExecutionError, RecoveryStage};
use l2_workbench::job::{MemoryBudget, MemoryClass, MemoryLease};

// Allow the live hash table and its replacement during a growth operation
const HASH_BUCKETS_PER_ENTRY: usize = 8;
const HASH_CONTROL_BYTES_PER_ENTRY: usize = 16;

pub(super) fn new(
    memory: Option<&MemoryBudget>,
) -> Result<Option<MemoryLease>, RecoveryExecutionError> {
    memory
        .map(|memory| memory.try_reserve(MemoryClass::Executor, 0))
        .transpose()
        .map_err(operational)
}

pub(super) fn hash_row<K>(memory: &mut Option<MemoryLease>) -> Result<(), RecoveryExecutionError> {
    admit(memory, hash_entry::<K, u64>()?)
}

pub(super) fn release_hash_rows<K>(
    memory: &mut Option<MemoryLease>,
    rows: usize,
) -> Result<(), RecoveryExecutionError> {
    if let Some(memory) = memory {
        let retained = hash_entry::<K, u64>()?
            .checked_mul(rows)
            .and_then(|bytes| memory.bytes().checked_sub(bytes as u64))
            .ok_or(RecoveryError::InvariantFailure)?;
        memory.try_resize(retained).map_err(operational)?;
    }
    Ok(())
}

pub(super) fn validated_range<T>(
    memory: &mut Option<MemoryLease>,
    new_receipt: bool,
    resident: bool,
) -> Result<(), RecoveryExecutionError> {
    // One full BTree node per edge also bounds sparse trees with different receipt IDs
    let tree = if resident {
        l2_workbench::btree_node_bytes::<u64, ()>().ok_or(RecoveryError::AllocationFailed)?
    } else {
        0
    };
    let bytes = if new_receipt {
        hash_entry::<u64, T>()?
            .checked_add(tree)
            .ok_or(RecoveryError::AllocationFailed)?
    } else {
        tree
    };
    admit(memory, bytes)
}

// A temporary SQLite database has no reusable pathname. Each index can
// be reconstructed from the authenticated evidence prefix after a restart
pub(super) fn open_index(
    memory: &mut Option<MemoryLease>,
) -> Result<rusqlite::Connection, RecoveryExecutionError> {
    // One 256 KiB cache plus statements, bucket counts, the schema and a page
    admit(memory, 512 << 10)?;
    let db = rusqlite::Connection::open("").map_err(operational)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA cache_size=-256;
         PRAGMA temp_store=FILE; PRAGMA mmap_size=0;",
    )
    .map_err(operational)?;
    Ok(db)
}

pub(super) fn end_range_spill(
    memory: &mut Option<MemoryLease>,
    pairs: usize,
) -> Result<(), RecoveryExecutionError> {
    if let Some(memory) = memory {
        let retained = l2_workbench::btree_node_bytes::<u64, ()>()
            .and_then(|size| size.checked_mul(pairs))
            .and_then(|bytes| memory.bytes().checked_sub(bytes as u64))
            .ok_or(RecoveryError::InvariantFailure)?;
        memory.try_resize(retained).map_err(operational)?;
    }
    Ok(())
}

fn hash_entry<K, V>() -> Result<usize, RecoveryExecutionError> {
    size_of::<(K, V)>()
        .checked_add(1)
        .and_then(|bytes| bytes.checked_mul(HASH_BUCKETS_PER_ENTRY))
        .and_then(|bytes| bytes.checked_add(HASH_CONTROL_BYTES_PER_ENTRY))
        .ok_or_else(|| RecoveryError::AllocationFailed.into())
}

fn admit(memory: &mut Option<MemoryLease>, bytes: usize) -> Result<(), RecoveryExecutionError> {
    let Some(memory) = memory else {
        return Ok(());
    };
    let requested = u64::try_from(bytes)
        .ok()
        .and_then(|bytes| memory.bytes().checked_add(bytes))
        .ok_or(RecoveryError::AllocationFailed)?;
    memory.try_resize(requested).map_err(operational)
}

pub(super) fn operational(error: impl std::error::Error + 'static) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::StructuralValidation,
        source: Box::new(error),
    }
}
