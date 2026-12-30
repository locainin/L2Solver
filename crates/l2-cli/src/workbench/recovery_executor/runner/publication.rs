//! Keep large graphs from consuming the capacity needed to describe a partial result

use super::executor::Executor;
use crate::workbench::recovery_executor::{
    RecoveryError, RecoveryExecutionError, case_index_memory,
};
use l2_workbench::job::{MemoryClass, MemoryError, MemoryLease};

// Keep 2 MiB for the gzip writer, 1 MiB for the blob index and 1 MiB
// for JSON buffers. Count the actual peak receipt decoder separately
const WRITER_BYTES: u64 = 4 << 20;
// Each blocked interval adds its scope, compact index and two omission messages
const BLOCKED_INTERVAL_BYTES: u64 = 2048;

#[derive(Default)]
pub(super) struct Allowance {
    held: Option<MemoryLease>,
    measured_nodes: usize,
    measured_omissions: usize,
    decoder_bytes: u64,
    text_bytes: u64,
    stalled: bool,
}

impl Allowance {
    pub(super) fn update(&mut self, executor: &Executor<'_>) -> Result<(), RecoveryExecutionError> {
        let Some(budget) = &executor.memory else {
            return Ok(());
        };
        // Small graphs share their startup allowance. Delay the extra charge
        // until a graph reaches the size of the publication index cache
        if self.stalled
            || executor.memory_limited
            || executor.case.node_limit() <= l2_workbench::evidence::MAX_NODES
            || executor.case.charged_memory_bytes().unwrap_or(0) < 1 << 20
        {
            return Ok(());
        }
        // A restored checkpoint starts with a complete prefix. After that
        // inspect only appended nodes. Publication expands one report at a time
        let nodes = executor.case.nodes();
        for node in nodes
            .get(self.measured_nodes..)
            .ok_or(RecoveryError::InvariantFailure)?
        {
            self.decoder_bytes = self
                .decoder_bytes
                .max(executor.case.export_receipt_scratch_bytes(node)?);
        }
        self.measured_nodes = nodes.len();
        let appended = executor
            .omissions
            .get(self.measured_omissions..)
            .ok_or(RecoveryError::InvariantFailure)?;
        for omission in appended {
            let bytes =
                crate::output::display_bytes(omission).map_err(case_index_memory::operational)?;
            self.text_bytes = self
                .text_bytes
                .checked_add(bytes as u64)
                .and_then(|n| n.checked_add(size_of::<String>() as u64))
                .ok_or(RecoveryError::AllocationFailed)?;
        }
        self.measured_omissions = executor.omissions.len();
        // StageLedger emits exactly two ASCII bytes per candidate. Reserve
        // in small batches so the shared budget is not locked per candidate
        let bytes = WRITER_BYTES
            .saturating_add(self.decoder_bytes)
            .saturating_add(self.text_bytes)
            .saturating_add((executor.coordinator.candidate_count() as u64).saturating_mul(2))
            .saturating_add(
                (executor.frame_queue.active_count() as u64).saturating_mul(BLOCKED_INTERVAL_BYTES),
            )
            .checked_next_multiple_of(64 << 10)
            .ok_or(RecoveryError::AllocationFailed)?;
        let reservation = if let Some(held) = self.held.as_mut() {
            if held.bytes() == bytes {
                return Ok(());
            }
            held.try_resize(bytes)
        } else {
            budget
                .try_reserve(MemoryClass::Publication, bytes)
                .map(|lease| self.held = Some(lease))
        };
        match reservation {
            // Keep previously secured headroom if another worker is busy.
            // Actual allocations still have to pass admission after handoff
            Err(MemoryError::Limit { .. }) => self.stalled = true,
            Err(error) => return Err(case_index_memory::operational(error)),
            Ok(()) => {}
        }
        Ok(())
    }
}
