//! Recover a whole indexed run when the discovered layout composes exactly

use super::super::input::RecordFrameInput;
use crate::workbench::{
    records::service::RecordRun,
    recovery_executor::{Executor, RecoveryError, RecoveryExecutionError, case_input::json_usize},
};
use l2_workbench::protocol::{RecordCount, RecordLimits, RecordSchema, parse_records_with_limits};

// An UntilEnd schema with no preamble is closed under concatenation only when
// each constituent frame parses all the way to its own end. Parsing the combined
// bytes alone could join a truncated record to an unrelated following frame
pub(super) fn independent_records(
    bytes: &[u8],
    width: usize,
    schema: &RecordSchema,
    limits: RecordLimits,
) -> bool {
    if schema.records_offset != 0
        || schema.count != RecordCount::UntilEnd
        || width == 0
        || bytes.is_empty()
        || bytes.len() > limits.max_input_bytes
        || !bytes.len().is_multiple_of(width)
    {
        return false;
    }
    let mut remaining = limits.max_records;
    for frame in bytes.chunks_exact(width) {
        let Ok(parsed) = parse_records_with_limits(frame, schema, limits) else {
            return false;
        };
        let Some(left) = remaining.checked_sub(parsed.records().len()) else {
            return false;
        };
        remaining = left;
    }
    true
}

impl Executor<'_> {
    pub(super) fn full_run_inputs(
        &mut self,
        frames: &[RecordFrameInput],
        schema: &RecordSchema,
    ) -> Result<Option<Vec<u64>>, RecoveryExecutionError> {
        let mut full = Vec::new();
        let mut indexed = Vec::new();
        let mut occurrences = 0usize;
        for run in frames.chunk_by(|a, b| a.receipt_node_id == b.receipt_node_id) {
            let first = run.first().ok_or(RecoveryError::InvariantFailure)?;
            let receipt = self
                .case
                .node(first.receipt_node_id)
                .ok_or(RecoveryError::InvariantFailure)?;
            if receipt.details.get("individually_materialized").is_none() {
                occurrences = occurrences.saturating_add(run.len());
                full.extend(run.iter().map(|frame| frame.node_id));
                continue;
            }
            let count = json_usize(&receipt.details, "frame_count")
                .ok_or(RecoveryError::InvariantFailure)?;
            occurrences = occurrences.saturating_add(count);
            let input = receipt
                .details
                .get("input_node")
                .and_then(serde_json::Value::as_u64)
                .ok_or(RecoveryError::InvariantFailure)?;
            let width = json_usize(&receipt.details, "frame_width")
                .ok_or(RecoveryError::InvariantFailure)?;
            full.push(input);
            indexed.push((input, width));
        }
        // Decide on the whole batch before charging a speculative parse. Several
        // short runs together may require a cursor to preserve frame boundaries
        if indexed.is_empty() || occurrences > RecordRun::INLINE_FRAMES {
            return Ok(None);
        }
        for (input, width) in indexed {
            let length = self.node_bytes(input)?.len();
            if !self.charge_record_case_work(length)? {
                return Ok(None);
            }
            let limits = self.policy.record_limits;
            if !independent_records(self.node_bytes(input)?, width, schema, limits) {
                return Ok(None);
            }
        }
        Ok(Some(full))
    }
}
