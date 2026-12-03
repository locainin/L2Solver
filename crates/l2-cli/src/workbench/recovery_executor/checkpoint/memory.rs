//! Admit owned checkpoint metadata before rebuilding executor state

use super::{RecoveryError, RecoveryExecutionError, history_preflight, operational};
use l2_workbench::job::{
    JsonMemoryAdmission, JsonMemoryError, MemoryBudget, MemoryClass, MemoryLease, admit_json,
};
#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_executor_checkpoint/history_memory.rs"]
mod tests;

pub(super) fn admit(
    bytes: &[u8],
    memory: Option<&MemoryBudget>,
) -> Result<Option<JsonMemoryAdmission>, RecoveryExecutionError> {
    memory
        .map(|memory| admit_json(bytes, memory, MemoryClass::Executor))
        .transpose()
        .map_err(|error| match error {
            JsonMemoryError::Memory(error) => operational(error),
            JsonMemoryError::InvalidJson { .. } | JsonMemoryError::SizeOverflow => {
                RecoveryError::InvalidCheckpoint.into()
            }
        })
}

pub(super) fn admit_histories(
    bytes: &[u8],
    memory: Option<&MemoryBudget>,
    maximum: usize,
) -> Result<Option<MemoryLease>, RecoveryExecutionError> {
    let histories = history_preflight::read(bytes).map_err(|_| RecoveryError::InvalidCheckpoint)?;
    let mut retained = 0_usize;
    for history in &histories {
        let storage = l2_workbench::protocol::RelationalReplayHistory::checkpoint_storage_bytes(
            history.entry_capacity,
            history.marker_bytes,
        )
        .ok_or(RecoveryError::InvalidCheckpoint)?;
        if history.max_bytes > maximum || storage > history.max_bytes {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        retained = retained
            .checked_add(storage)
            .filter(|bytes| *bytes <= maximum)
            .ok_or(RecoveryError::InvalidCheckpoint)?;
    }
    if histories.is_empty() {
        return Ok(None);
    }
    let peak = maximum
        .checked_mul(2)
        .and_then(|bytes| u64::try_from(bytes).ok())
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    memory
        .map(|memory| memory.try_reserve(MemoryClass::Executor, peak))
        .transpose()
        .map_err(operational)
}
