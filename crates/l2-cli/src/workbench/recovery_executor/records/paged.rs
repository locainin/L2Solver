//! Yield between fixed-width pages without removing the queued assembly candidate

use super::{Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryTask};
use crate::workbench::records::service::RecordCursor;
use l2_workbench::{
    protocol::{RecordLimits, RecordSchema},
    recovery::RecoveryError,
};
use std::error::Error;

pub(in crate::workbench::recovery_executor) type IndexedInput =
    Result<Box<RecordCursor>, Box<dyn Error>>;

pub(in crate::workbench::recovery_executor) enum PageStep {
    Ordinary,
    More,
    Ready(IndexedInput),
}

struct Batch<'a> {
    inputs: Vec<u64>,
    schema: &'a RecordSchema,
    limits: RecordLimits,
}

impl Executor<'_> {
    fn record_batch(
        &self,
        id: RecoveryCandidateId,
    ) -> Result<Option<Batch<'_>>, RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(id)
            .ok_or(RecoveryError::InvalidCheckpoint)?;
        let RecoveryTask::AssembleRecords(schema) = candidate.task() else {
            return Ok(None);
        };
        let mut has_run = false;
        let mut length = 0usize;
        let mut inputs = Vec::new();
        for input in candidate.inputs() {
            let node = *input
                .origin_node_ids()
                .first()
                .ok_or(RecoveryError::InvariantFailure)?;
            let source = self
                .case
                .node(node)
                .ok_or(RecoveryError::InvariantFailure)?;
            has_run |= source.kind == crate::workbench::records::service::RecordRun::KIND;
            let size = source
                .blob
                .as_deref()
                .and_then(|id| self.case.blob(id))
                .ok_or(RecoveryError::InvariantFailure)?
                .bytes
                .len();
            length = length
                .checked_add(size)
                .ok_or(RecoveryError::InvariantFailure)?;
            inputs.push(node);
        }
        if !has_run {
            return Ok(None);
        }
        let mut limits = self.policy.record_limits;
        let remaining = self.record_phase_work_budget()?.0;
        // The admission checks are repeated at the final candidate commit. No
        // work counters change while an unfinished page still owns the cursor
        if length >= remaining || length > limits.max_input_bytes {
            return Ok(None);
        }
        limits.max_report_bytes = limits.max_report_bytes.min(remaining - length);
        Ok(Some(Batch {
            inputs,
            schema,
            limits,
        }))
    }

    pub(in crate::workbench::recovery_executor) fn validate_record_cursor(
        &self,
        cursor: &mut RecordCursor,
    ) -> Result<(), RecoveryError> {
        let batch = self
            .record_batch(cursor.candidate)
            .ok()
            .flatten()
            .ok_or(RecoveryError::InvalidCheckpoint)?;
        cursor
            .validate(self.case, &batch.inputs, batch.schema, batch.limits)
            .map_err(|_| RecoveryError::InvalidCheckpoint)
    }

    pub(in crate::workbench::recovery_executor) fn advance_records(
        &self,
        id: RecoveryCandidateId,
        active: &mut Option<Box<RecordCursor>>,
    ) -> Result<PageStep, RecoveryExecutionError> {
        // The queued task and its admitted limits cannot change between pages
        // Avoid scanning every physical input again to advance one source
        let (mut cursor, schema) = if let Some(cursor) = active.take() {
            let candidate = self
                .coordinator
                .candidate(id)
                .filter(|_| cursor.candidate == id)
                .ok_or(RecoveryError::InvalidCheckpoint)?;
            let RecoveryTask::AssembleRecords(schema) = candidate.task() else {
                return Err(RecoveryError::InvalidCheckpoint.into());
            };
            (cursor, schema)
        } else {
            let Some(batch) = self.record_batch(id)? else {
                return Ok(PageStep::Ordinary);
            };
            match RecordCursor::start(self.case, id, &batch.inputs, batch.limits) {
                Ok(Some(cursor)) => (Box::new(cursor), batch.schema),
                Ok(None) => return Ok(PageStep::Ordinary),
                Err(error) => return Ok(PageStep::Ready(Err(error))),
            }
        };
        match cursor.advance(self.case, schema) {
            Ok(false) => {
                *active = Some(cursor);
                Ok(PageStep::More)
            }
            Ok(true) => Ok(PageStep::Ready(Ok(cursor))),
            Err(error) => Ok(PageStep::Ready(Err(error))),
        }
    }

    pub(in crate::workbench::recovery_executor) fn commit_indexed_records(
        &mut self,
        id: RecoveryCandidateId,
        input: IndexedInput,
    ) -> Result<(), RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(id)
            .ok_or(RecoveryError::InvariantFailure)?
            .clone();
        let RecoveryTask::AssembleRecords(schema) = candidate.task() else {
            return Err(RecoveryError::InvariantFailure.into());
        };
        self.execute_record_candidate(id, &candidate, schema, Some(input))
    }
}
