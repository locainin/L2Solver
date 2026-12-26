//! Bounded cursor encoding with explicit caller-owned assessment conversion

mod wire;

pub(in super::super) use wire::deserialize_candidate;

use super::{
    CURSOR_VERSION, PairStage, RelationalCandidateOutputs, RelationalCursorError,
    RelationalRestoreBudget, RelationalSearchCursor, RelationalSearchSession,
    RelationalTransformCandidate, RelationalTransformEvaluationContext, RetainedCandidate,
    history_identity, restoration_scratch_bytes, validate_cursor,
};
use crate::job::{Job, JsonMemoryError, MemoryBudget, MemoryClass, MemoryLease, admit_json};
use serde_json::{Value, value::RawValue};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Write};
use wire::{
    CursorOwned, CursorRef, EncodedAssessment, Envelope, LimitedWriter, PairStageRef, PositionRef,
    SearchRef, admit_parse_scratch, memory_failure,
};

pub(super) fn reserve<E>(
    memory: &MemoryBudget,
    bytes: u64,
) -> Result<MemoryLease, RelationalCursorError<E>> {
    memory
        .try_reserve(MemoryClass::Executor, bytes)
        .map_err(memory_failure)
}

pub(super) fn check_job<E>(job: Option<&Job>) -> Result<(), RelationalCursorError<E>> {
    if let Some(job) = job {
        job.check_cancelled()
            .map_err(|error| RelationalCursorError::Search(error.into()))?;
    }
    Ok(())
}

impl RelationalSearchSession<'_, '_> {
    /// Encode a bounded cursor and the exact active history identity
    ///
    /// The encoder writes one JSON value to a bounded writer without cloning the assessment.
    /// The cursor must have been returned by this session at a completed-candidate boundary.
    /// Keep the returned lease until the encoded bytes are no longer retained.
    ///
    /// # Errors
    /// Returns an error for an incompatible cursor, allocation, byte limit, or encoder failure
    #[expect(
        clippy::too_many_lines,
        reason = "keep admitted checkpoint buffers in one encoding transaction"
    )]
    pub fn encode_checkpoint<T, E, F>(
        &self,
        cursor: &RelationalSearchCursor<T>,
        max_bytes: usize,
        memory: &MemoryBudget,
        mut encode: F,
    ) -> Result<(Vec<u8>, MemoryLease), RelationalCursorError<E>>
    where
        F: FnMut(&T, &mut dyn Write) -> Result<(), E>,
    {
        if self.complete || cursor.session_id != self.session_id || cursor.identity != self.identity
        {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        check_job(self.job)?;
        let history_bytes = match self.history.as_deref() {
            Some(history) => history
                .checkpoint_scratch_bytes()
                .ok_or(RelationalCursorError::CheckpointTooLarge)?,
            None => 0,
        };
        let history_memory = reserve(memory, history_bytes)?;
        let history_identity = history_identity(self.history.as_deref(), self.job)
            .map_err(RelationalCursorError::Search)?;
        drop(history_memory);
        let assessment_slots = cursor
            .search
            .candidates
            .len()
            .checked_mul(2 * size_of::<EncodedAssessment>())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(RelationalCursorError::CheckpointTooLarge)?;
        let _assessment_slots = reserve(memory, assessment_slots)?;
        let mut parse_memory = reserve(memory, 0)?;
        let mut assessments = Vec::new();
        assessments
            .try_reserve_exact(cursor.search.candidates.len())
            .map_err(|_| RelationalCursorError::AllocationFailed)?;
        let mut assessment_bytes = 0_usize;
        for candidate in &cursor.search.candidates {
            check_job(self.job)?;
            // The combined assessment stream cannot grow beyond the checkpoint ceiling
            let mut writer =
                LimitedWriter::new(max_bytes.saturating_sub(assessment_bytes), memory, self.job)
                    .map_err(memory_failure)?;
            let result = encode(&candidate.assessment, &mut writer);
            if writer.cancelled
                || writer.failed_allocation
                || writer.exceeded
                || writer.memory_error.is_some()
            {
                return Err(writer.failure());
            }
            check_job(self.job)?;
            result.map_err(RelationalCursorError::Assessment)?;
            assessment_bytes = assessment_bytes
                .checked_add(writer.bytes.len())
                .ok_or(RelationalCursorError::CheckpointTooLarge)?;
            admit_parse_scratch(&mut parse_memory, writer.bytes.len())?;
            let _: &RawValue = serde_json::from_slice(&writer.bytes)
                .map_err(|_| RelationalCursorError::InvalidCheckpoint)?;
            assessments.push(EncodedAssessment {
                bytes: writer.bytes,
                _memory: writer.memory,
            });
        }
        let stage = match &cursor.position.stage {
            PairStage::Initial { next } if cursor.schedule.is_none() => {
                PairStageRef::Initial { next: *next }
            }
            PairStage::Absolute { schedule: None } => PairStageRef::Absolute {
                schedule: cursor
                    .schedule
                    .as_ref()
                    .ok_or(RelationalCursorError::InvalidCheckpoint)?
                    .into(),
            },
            PairStage::Anchored { next } if cursor.schedule.is_none() => {
                PairStageRef::Anchored { next: *next }
            }
            _ => return Err(RelationalCursorError::InvalidCheckpoint),
        };
        let payload = CursorRef {
            identity: self.identity,
            history_identity,
            search: SearchRef {
                search: &cursor.search,
                assessments: &assessments,
            },
            payload_locators: &cursor.prepared.payload_locators,
            absolute_locators_complete: cursor.prepared.absolute_locators_complete,
            initial_pairs: &cursor.initial_pairs,
            pre_evaluated: &cursor.pre_evaluated,
            position: PositionRef {
                stage,
                current: &cursor.position.current,
            },
        };
        let mut writer = LimitedWriter::new(max_bytes, memory, self.job).map_err(memory_failure)?;
        if serde_json::to_writer(&mut writer, &payload).is_err() {
            return Err(writer.failure());
        }
        let digest = Sha256::digest(&writer.bytes).into();
        admit_parse_scratch(&mut parse_memory, writer.bytes.len())?;
        let raw: &RawValue = serde_json::from_slice(&writer.bytes)
            .map_err(|_| RelationalCursorError::InvalidCheckpoint)?;
        let mut output = LimitedWriter::new(max_bytes, memory, self.job).map_err(memory_failure)?;
        if serde_json::to_writer(
            &mut output,
            &Envelope {
                version: CURSOR_VERSION,
                digest,
                payload: raw,
            },
        )
        .is_err()
        {
            return Err(output.failure());
        }
        check_job(self.job)?;
        Ok((output.bytes, output.memory))
    }

    /// Admit and restore a checkpoint before converting caller-owned assessments
    ///
    /// The history must come from the same committed generation as the cursor. Cohort identity,
    /// plan, history, search positions, and captured output provenance are checked before the
    /// callback can inspect a candidate. The returned lease must remain live until the restored
    /// cursor and its retained results have been consumed. Caller-specific assessment allocations
    /// need separate admission because their representation is controlled by the callback.
    /// The executor must only restore checkpoints, history, and gate state from its own trusted
    /// committed generation. A checksum and structural validation cannot prove that claimed
    /// previous candidate evaluations were actually performed. Captured output bytes are checked
    /// against the rule and source independently before they reach the caller's decoder
    /// Restore work is charged to `work`, separate from the frozen search counters, including
    /// failed or cancelled attempts. JSON parsing is bounded by `max_bytes` and checked for
    /// cancellation immediately before and after each parse
    /// The decoder receives the same work meter and can return `RestoreWorkLimit` if its own
    /// evidence validation cannot fit in the remaining allowance
    /// Its context borrows the validated session partition and reports remaining search work at
    /// the checkpoint boundary, not the work remaining during the original candidate evaluation
    ///
    /// # Errors
    /// Returns an error for incompatible data, denied memory, cancellation, or decoder failure
    #[expect(
        clippy::too_many_lines,
        reason = "keep validation and rollback in one restoration transaction"
    )]
    pub fn restore_checkpoint<T, E, F>(
        &mut self,
        bytes: &[u8],
        max_bytes: usize,
        memory: &MemoryBudget,
        work: &mut RelationalRestoreBudget,
        mut decode: F,
    ) -> Result<(RelationalSearchCursor<T>, MemoryLease), RelationalCursorError<E>>
    where
        F: FnMut(
            &RelationalTransformEvaluationContext<'_>,
            &RelationalTransformCandidate,
            Option<&RelationalCandidateOutputs>,
            Value,
            &mut RelationalRestoreBudget,
        ) -> Result<T, RelationalCursorError<E>>,
    {
        if bytes.len() > max_bytes {
            return Err(RelationalCursorError::CheckpointTooLarge);
        }
        // A restore starts a fresh session so no other live cursor can share this history
        if self.complete || self.prepared.is_none() {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        check_job(self.job)?;
        // Admit escaped-string scratch and retained bytes before the Base64 decoder runs
        let admission =
            admit_json(bytes, memory, MemoryClass::Executor).map_err(|error| match error {
                JsonMemoryError::InvalidJson { .. } => RelationalCursorError::InvalidCheckpoint,
                JsonMemoryError::SizeOverflow => RelationalCursorError::CheckpointTooLarge,
                JsonMemoryError::Memory(error) => {
                    RelationalCursorError::Memory(JsonMemoryError::Memory(error))
                }
            })?;
        check_job(self.job)?;
        let envelope: Envelope<'_> =
            serde_json::from_slice(bytes).map_err(|_| RelationalCursorError::InvalidCheckpoint)?;
        check_job(self.job)?;
        if envelope.version != CURSOR_VERSION
            || <[u8; 32]>::from(Sha256::digest(envelope.payload.get().as_bytes()))
                != envelope.digest
        {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        let mut saved: CursorOwned = serde_json::from_str(envelope.payload.get())
            .map_err(|_| RelationalCursorError::InvalidCheckpoint)?;
        check_job(self.job)?;
        if saved.identity != self.identity {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        let history_bytes = match self.history.as_deref() {
            Some(history) => history
                .checkpoint_scratch_bytes()
                .ok_or(RelationalCursorError::CheckpointTooLarge)?,
            None => 0,
        };
        let history_memory = reserve(memory, history_bytes)?;
        let identity = history_identity(self.history.as_deref(), self.job)
            .map_err(RelationalCursorError::Search)?;
        drop(history_memory);
        if saved.history_identity != identity {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        if saved.payload_locators.len() > self.plan.limits.max_locator_candidates
            || saved.search.candidates.len() > self.plan.limits.max_retained_candidates
            || saved.pre_evaluated.len()
                > self
                    .plan
                    .limits
                    .max_candidates
                    .saturating_add(super::INITIAL_RANK_ORDERED_PAIR_WINDOW)
        {
            return Err(RelationalCursorError::InvalidCheckpoint);
        }
        let base = self
            .prepared
            .as_ref()
            .ok_or(RelationalCursorError::InvalidCheckpoint)?;
        let validation_bytes = restoration_scratch_bytes(
            base,
            &saved.payload_locators,
            &saved.search,
            &saved.position,
            saved.pre_evaluated.len(),
        )
        .map_err(RelationalCursorError::Search)?;
        let _validation_memory = reserve(memory, validation_bytes)?;
        let mut pre_evaluated = BTreeSet::new();
        for (index, id) in saved.pre_evaluated.into_iter().enumerate() {
            if index.is_multiple_of(256) {
                check_job(self.job)?;
            }
            if !pre_evaluated.insert(id) {
                return Err(RelationalCursorError::InvalidCheckpoint);
            }
        }
        let mut prepared = self
            .prepared
            .take()
            .ok_or(RelationalCursorError::InvalidCheckpoint)?;
        let original_payloads =
            std::mem::replace(&mut prepared.payload_locators, saved.payload_locators);
        let original_complete = std::mem::replace(
            &mut prepared.absolute_locators_complete,
            saved.absolute_locators_complete,
        );
        let restored = (|| {
            validate_cursor(
                self.samples,
                &saved.search,
                &prepared,
                &saved.initial_pairs,
                &pre_evaluated,
                &saved.position,
                self.plan,
                self.options,
                self.job,
            )
            .map_err(RelationalCursorError::Search)?;
            let schedule = if let PairStage::Absolute { schedule } = &mut saved.position.stage {
                let saved_schedule = schedule
                    .take()
                    .ok_or(RelationalCursorError::InvalidCheckpoint)?;
                Some(saved_schedule.restore(
                    &prepared.seed_locators,
                    &prepared.payload_locators,
                    saved.position.current.as_ref(),
                    self.job,
                    work,
                )?)
            } else {
                None
            };
            super::output::verify_retained_outputs(
                self.samples,
                &prepared,
                &saved.search,
                self.plan,
                self.job,
                work,
            )?;
            check_job(self.job)?;
            let mut candidates = Vec::new();
            candidates
                .try_reserve_exact(saved.search.candidates.len())
                .map_err(|_| RelationalCursorError::AllocationFailed)?;
            // All library-owned source ranges and digests have passed before this bridge runs
            for retained in std::mem::take(&mut saved.search.candidates) {
                check_job(self.job)?;
                let context = RelationalTransformEvaluationContext {
                    discovery_sessions: &prepared.discovery_sessions,
                    heldout_sessions: &prepared.heldout_sessions,
                    work_bytes_remaining: self.plan.limits.max_work_bytes - saved.search.work_bytes,
                };
                let decoded = decode(
                    &context,
                    &retained.candidate,
                    retained.outputs.as_ref(),
                    retained.assessment,
                    work,
                );
                check_job(self.job)?;
                candidates.push(RetainedCandidate {
                    candidate: retained.candidate,
                    priority: retained.priority,
                    assessment: decoded?,
                    outputs: retained.outputs,
                    captured_output_bytes: retained.captured_output_bytes,
                    output_capture_omitted: retained.output_capture_omitted,
                    search_order: retained.search_order,
                });
            }
            Ok((schedule, candidates))
        })();
        let (schedule, candidates) = match restored {
            Ok(restored) => restored,
            Err(error) => {
                prepared.payload_locators = original_payloads;
                prepared.absolute_locators_complete = original_complete;
                self.prepared = Some(prepared);
                return Err(error);
            }
        };
        let cursor = RelationalSearchCursor {
            identity: self.identity,
            session_id: self.session_id,
            search: saved.search.with_candidates(candidates),
            prepared,
            schedule,
            initial_pairs: saved.initial_pairs,
            pre_evaluated,
            position: saved.position,
        };
        Ok((cursor, admission.into_retained()))
    }
}
