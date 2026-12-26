use super::state::{
    DerivedDiscovery, DerivedFramingCohort, DerivedFramingCohortKey, DerivedGenerationId,
    PendingFramingInput, TransformOutputRegistration,
};
use crate::workbench::recovery_executor::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryStage,
    RecoveryTask, case_input,
    framing_discovery::{FramingDiscoveryPlan, FramingInput},
    record_discovery::{RecordCohortKey, RecordFrameInput},
};
use l2_workbench::{
    evidence::{Case, Node},
    protocol::ProtocolLimits,
    recovery::RecoveryError,
};
use serde_json::Value;
use std::collections::BTreeMap;

impl DerivedDiscovery {
    pub(in crate::workbench::recovery_executor) fn take_framing_cohorts(
        &mut self,
        limits: ProtocolLimits,
    ) -> Result<Vec<DerivedFramingCohort>, RecoveryExecutionError> {
        let pending = std::mem::take(&mut self.pending_framing);
        let mut cohorts = Vec::new();
        cohorts
            .try_reserve_exact(pending.len())
            .map_err(|source| operational("derived framing cohort allocation failed", source))?;
        for (key, entries) in pending {
            if let Some(cohort) = self.collect_framing_cohort(key, entries, limits)? {
                cohorts.push(cohort);
            }
        }
        Ok(cohorts)
    }

    fn collect_framing_cohort(
        &mut self,
        key: DerivedFramingCohortKey,
        mut entries: Vec<PendingFramingInput>,
        limits: ProtocolLimits,
    ) -> Result<Option<DerivedFramingCohort>, RecoveryExecutionError> {
        sort_pending_framing_inputs(&mut entries);
        let input_capacity = entries.len().min(limits.max_samples);
        let mut inputs = Vec::new();
        let mut parents = Vec::new();
        inputs
            .try_reserve_exact(input_capacity)
            .map_err(|source| operational("derived framing input allocation failed", source))?;
        parents
            .try_reserve_exact(input_capacity)
            .map_err(|source| operational("derived framing parent allocation failed", source))?;
        let mut retained = 0_usize;
        let mut total_bytes = 0_usize;
        for entry in entries {
            let input = entry.context.input;
            if let Some(reason) = framing_input_omission(&input, retained, total_bytes, limits) {
                self.record_omission(&input.source_id, reason)?;
                continue;
            }
            if input.byte_length == 0 {
                continue;
            }
            total_bytes = total_bytes
                .checked_add(input.byte_length)
                .ok_or_else(|| invalid_work("derived framing input bytes overflowed"))?;
            retained = retained
                .checked_add(1)
                .ok_or_else(|| invalid_work("derived framing input count overflowed"))?;
            inputs.push(input);
            parents.push(entry.parent);
        }
        if inputs.is_empty() {
            return Ok(None);
        }
        Ok(Some(DerivedFramingCohort {
            key: key.tcp,
            ancestry_id: ancestry_label(key.ancestry_id),
            inputs,
            parents,
        }))
    }

    pub(in crate::workbench::recovery_executor) fn take_record_cohorts(
        &mut self,
    ) -> BTreeMap<RecordCohortKey, Vec<(RecoveryCandidateId, RecordFrameInput)>> {
        std::mem::take(&mut self.pending_records)
    }

    pub(in crate::workbench::recovery_executor) fn take_omissions(
        &mut self,
    ) -> Result<Vec<RecoveryOmission>, RecoveryExecutionError> {
        let pending = std::mem::take(&mut self.omission_counts);
        let mut omissions = Vec::new();
        omissions
            .try_reserve_exact(pending.len())
            .map_err(|source| operational("derived omission allocation failed", source))?;
        for (source_id, reason_counts) in pending {
            let omitted_runs = reason_counts
                .values()
                .try_fold(0_usize, |total, count| total.checked_add(*count));
            let omitted_runs =
                omitted_runs.ok_or_else(|| invalid_work("derived omission count overflowed"))?;
            omissions.push(RecoveryOmission::FramingDiscoveryInputs {
                source_id: Some(source_id),
                omitted_runs,
                reason_counts,
            });
        }
        Ok(omissions)
    }
}

fn sort_pending_framing_inputs(entries: &mut [PendingFramingInput]) {
    entries.sort_by(|left, right| {
        left.context
            .input
            .session_order
            .cmp(&right.context.input.session_order)
            .then_with(|| {
                left.context
                    .input
                    .context
                    .session
                    .cmp(&right.context.input.context.session)
            })
            .then_with(|| {
                left.context
                    .input
                    .context
                    .direction
                    .cmp(&right.context.input.context.direction)
            })
            .then_with(|| {
                left.context
                    .input
                    .stream_offset
                    .cmp(&right.context.input.stream_offset)
            })
            .then_with(|| left.context.input.node_id.cmp(&right.context.input.node_id))
    });
}

pub(super) fn contextual_transform_output(
    case: &Case,
    input_node: u64,
    output_node: u64,
    receipt_node: u64,
) -> Result<(String, usize), RecoveryExecutionError> {
    let output = case
        .node(output_node)
        .ok_or(RecoveryError::UnknownEvidenceNode {
            node_id: output_node,
        })?;
    if output.kind != "decoding_output"
        || output
            .details
            .get("source_input_node")
            .and_then(Value::as_u64)
            != Some(input_node)
        || output
            .details
            .get("shared_transform_receipt")
            .and_then(Value::as_u64)
            != Some(receipt_node)
        || !output.ranges.is_empty()
    {
        return Err(RecoveryError::InvariantFailure.into());
    }
    let blob_id = output.blob.clone().ok_or(RecoveryError::InputBlobMissing {
        node_id: output_node,
    })?;
    let byte_length = case
        .blob(&blob_id)
        .map(|blob| blob.bytes.len())
        .ok_or(RecoveryError::InvariantFailure)?;
    Ok((blob_id, byte_length))
}

fn framing_input_omission(
    input: &FramingInput,
    retained: usize,
    total_bytes: usize,
    limits: ProtocolLimits,
) -> Option<&'static str> {
    if input.byte_length == 0 {
        None
    } else if input.byte_length > limits.max_run_bytes {
        Some("run_too_large")
    } else if retained >= limits.max_samples {
        Some("too_many_samples")
    } else if total_bytes
        .checked_add(input.byte_length)
        .is_none_or(|total| total > limits.max_total_bytes)
    {
        Some("total_bytes")
    } else {
        None
    }
}

pub(super) fn generation_id(input: &FramingInput, ancestry_id: u64) -> DerivedGenerationId {
    DerivedGenerationId {
        node_id: input.node_id,
        source_id: input.source_id.clone(),
        scope: input.context.scope.clone(),
        session: input.context.session,
        direction: input.context.direction,
        ancestry_id,
    }
}

pub(super) fn ancestry_label(ancestry_id: u64) -> String {
    format!("derived-{ancestry_id}")
}

pub(super) fn record_frame_input(
    frame: &Node,
    receipt_node_id: u64,
    context: &FramingInput,
) -> Result<RecordFrameInput, RecoveryExecutionError> {
    let frame_index = frame
        .details
        .get("frame_index")
        .and_then(Value::as_u64)
        .and_then(|index| usize::try_from(index).ok())
        .ok_or(RecoveryError::InvariantFailure)?;
    let stream_range = crate::workbench::framing_materialize::frame_stream_range(&frame.details)
        .ok_or(RecoveryError::InvariantFailure)?;
    let blob_id = frame.blob.clone().ok_or(RecoveryError::InvariantFailure)?;
    Ok(RecordFrameInput {
        node_id: frame.id,
        blob_id,
        receipt_node_id,
        session_node_id: context.episode_node_id,
        direction_node_id: context.direction_node_id,
        episode_node_id: context.episode_node_id,
        session_id: context.context.session,
        frame_index,
        stream_range,
        stream_offset: stream_range.start,
        byte_length: stream_range
            .end
            .checked_sub(stream_range.start)
            .ok_or(RecoveryError::InvariantFailure)?,
    })
}

pub(super) fn operational(
    message: &'static str,
    source: impl std::error::Error + 'static,
) -> RecoveryExecutionError {
    case_input::operational(RecoveryStage::FramingDiscovery, message, source)
}

pub(super) fn invalid_work(message: &'static str) -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(message.to_owned())
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn flush_derived_discovery(
        &mut self,
    ) -> Result<bool, RecoveryExecutionError> {
        if self.flush_derived_framing_discovery()? {
            return Ok(true);
        }
        self.flush_derived_record_discovery()
    }

    pub(in crate::workbench::recovery_executor) fn flush_derived_framing_discovery(
        &mut self,
    ) -> Result<bool, RecoveryExecutionError> {
        if !self.plan.discover_framing {
            self.derived_discovery.discard_pending_framing();
            return Ok(false);
        }
        let cohorts = self
            .derived_discovery
            .take_framing_cohorts(ProtocolLimits::default())?;
        let scheduled = !cohorts.is_empty();
        for cohort in cohorts {
            self.enqueue_derived_framing_discovery(cohort)?;
        }
        self.omissions
            .extend(self.derived_discovery.take_omissions()?);
        Ok(scheduled)
    }

    pub(in crate::workbench::recovery_executor) fn flush_derived_record_discovery(
        &mut self,
    ) -> Result<bool, RecoveryExecutionError> {
        if !self.plan.discover_records {
            self.derived_discovery.take_record_cohorts();
            self.omissions
                .extend(self.derived_discovery.take_omissions()?);
            return Ok(false);
        }
        let cohorts = self.derived_discovery.take_record_cohorts();
        let scheduled = !cohorts.is_empty();
        for (key, frames) in cohorts {
            self.enqueue_derived_record_discovery(key, frames)?;
        }
        self.omissions
            .extend(self.derived_discovery.take_omissions()?);
        Ok(scheduled)
    }

    pub(in crate::workbench::recovery_executor) fn seed_derived_tcp_contexts(
        &mut self,
        plan: &FramingDiscoveryPlan,
    ) -> Result<(), RecoveryExecutionError> {
        let transform_candidates_enabled = self.plan.discover_transforms
            || (self.plan.discover_framing && !self.plan.recipes.is_empty());
        if transform_candidates_enabled {
            self.derived_discovery
                .seed_tcp_contexts(plan, self.policy.resources.max_context_aliases)?;
            self.omissions
                .extend(self.derived_discovery.take_omissions()?);
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn register_derived_transform_output(
        &mut self,
        input_node: u64,
        output_node: u64,
        receipt_node: u64,
        parent: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(parent)
            .ok_or(RecoveryError::UnknownCandidate { id: parent })?;
        let RecoveryTask::Transform(recipe) = candidate.task() else {
            return Err(RecoveryError::InvariantFailure.into());
        };
        self.derived_discovery.register_transform_output(
            self.case,
            TransformOutputRegistration {
                input_node,
                output_node,
                receipt_node,
                parent,
                recipe,
                maximum_contexts: self.policy.resources.max_context_aliases,
                limits: ProtocolLimits::default(),
            },
        )?;
        self.omissions
            .extend(self.derived_discovery.take_omissions()?);
        Ok(())
    }
}
