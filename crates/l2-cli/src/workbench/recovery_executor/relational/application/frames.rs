use super::super::record_gate::{AcceptedFrameIdentity, AcceptedRecordSchema};
use super::super::{
    DecodedFrameOutput, RecoveryExecutionError, check_cancelled, invalid_policy, operational,
    reserve_exact,
};
use super::types::{AggregateOutput, DecodedFrameBytes, DecodedFrameContext, SampleIndex};
use l2_workbench::{
    artifact::{ArtifactValidationPolicy, ArtifactValidator},
    job::Job,
    protocol::{
        ByteRange, RecordSchemaStrategy, RelationalAppliedOutput, RelationalOutputMapping,
        RelationalTransformRule,
    },
    recovery::RecoveryError,
};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::HashSet};

pub(in crate::workbench::recovery_executor::relational) fn concatenate_outputs(
    outputs: &[RelationalAppliedOutput],
    aggregate_length: usize,
    job: Option<&Job>,
) -> Result<AggregateOutput, RecoveryExecutionError> {
    check_cancelled(job)?;
    let mut bytes = reserve_exact(
        aggregate_length,
        "relational aggregate output allocation failed",
    )?;
    let mapping_count = outputs
        .iter()
        .try_fold(0_usize, |total, output| {
            total.checked_add(output.payload_mappings.len())
        })
        .ok_or_else(|| invalid_policy("relational payload mapping count overflowed"))?;
    let mut payload_mappings = reserve_exact(
        mapping_count,
        "relational payload mapping allocation failed",
    )?;
    let mut seed_samples =
        reserve_exact(outputs.len(), "relational aggregate seed allocation failed")?;
    let mut session_ids = reserve_exact(
        outputs.len(),
        "relational aggregate session allocation failed",
    )?;
    let mut session_orders = reserve_exact(
        outputs.len(),
        "relational aggregate order allocation failed",
    )?;
    let mut session_work = 0_usize;
    for applied in outputs {
        validate_output_mappings(&applied.payload_mappings, applied.bytes.len(), job)?;
        let aggregate_offset = bytes.len();
        bytes.extend_from_slice(&applied.bytes);
        append_aggregate_mappings(
            &mut payload_mappings,
            aggregate_offset,
            &applied.payload_mappings,
            job,
        )?;
        seed_samples.push(applied.seed_sample);
        session_ids.push(applied.session.session);
        session_orders.push(applied.session_order);
        session_work = session_work
            .checked_add(applied.work_bytes)
            .ok_or_else(|| invalid_policy("relational session work overflowed"))?;
    }
    Ok(AggregateOutput {
        bytes,
        payload_mappings,
        seed_samples,
        session_ids,
        session_orders,
        session_work,
    })
}

fn validate_output_mappings(
    mappings: &[RelationalOutputMapping],
    output_length: usize,
    job: Option<&Job>,
) -> Result<(), RecoveryExecutionError> {
    let mut next_output_start = 0_usize;
    let mut samples = HashSet::new();
    check_cancelled(job)?;
    samples
        .try_reserve(mappings.len())
        .map_err(|source| operational("relational mapping index allocation failed", source))?;
    for (index, mapping) in mappings.iter().enumerate() {
        if index.is_multiple_of(256) {
            check_cancelled(job)?;
        }
        let source_length = mapping
            .source_range
            .end
            .checked_sub(mapping.source_range.start)
            .ok_or(RecoveryError::InvariantFailure)?;
        let mapped_output_length = mapping
            .output_range
            .end
            .checked_sub(mapping.output_range.start)
            .ok_or(RecoveryError::InvariantFailure)?;
        if mapping.sample == 0
            || !samples.insert(mapping.sample)
            || source_length == 0
            || source_length != mapped_output_length
            || mapping.output_range.start != next_output_start
            || mapping.output_range.end > output_length
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        next_output_start = mapping.output_range.end;
    }
    if mappings.is_empty() || next_output_start != output_length {
        return Err(RecoveryError::InvariantFailure.into());
    }
    Ok(())
}

fn append_aggregate_mappings(
    mappings: &mut Vec<RelationalOutputMapping>,
    aggregate_offset: usize,
    applied_mappings: &[RelationalOutputMapping],
    job: Option<&Job>,
) -> Result<(), RecoveryExecutionError> {
    for (index, mapping) in applied_mappings.iter().enumerate() {
        if index.is_multiple_of(256) {
            check_cancelled(job)?;
        }
        let output_range = mapping.output_range;
        mappings.push(RelationalOutputMapping {
            sample: mapping.sample,
            source_range: mapping.source_range,
            output_range: ByteRange {
                start: aggregate_offset
                    .checked_add(output_range.start)
                    .ok_or_else(|| invalid_policy("relational payload offset overflowed"))?,
                end: aggregate_offset
                    .checked_add(output_range.end)
                    .ok_or_else(|| invalid_policy("relational payload offset overflowed"))?,
            },
        });
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::workbench::recovery_executor::relational) fn decoded_payload_frames(
    context: &DecodedFrameContext<'_>,
    applied: &RelationalAppliedOutput,
    rule: &RelationalTransformRule,
    transformed_output_sha256: &str,
) -> Result<Vec<DecodedFrameOutput>, RecoveryExecutionError> {
    decoded_payload_frames_indexed(context, None, applied, rule, transformed_output_sha256)
}

pub(in crate::workbench::recovery_executor::relational) fn decoded_payload_frames_indexed(
    context: &DecodedFrameContext<'_>,
    sample_index: Option<&SampleIndex>,
    applied: &RelationalAppliedOutput,
    rule: &RelationalTransformRule,
    transformed_output_sha256: &str,
) -> Result<Vec<DecodedFrameOutput>, RecoveryExecutionError> {
    validate_output_mappings(&applied.payload_mappings, applied.bytes.len(), context.job)?;
    let mut frames = reserve_exact(
        applied.payload_mappings.len(),
        "decoded relational frame allocation failed",
    )?;
    for mapping in &applied.payload_mappings {
        check_cancelled(context.job)?;
        let (sample, stored) = if let Some(index) = sample_index {
            let &(sample_pos, stored_pos) = index
                .by_node_id
                .get(&mapping.sample)
                .ok_or(RecoveryError::InvariantFailure)?;
            (
                context
                    .samples
                    .get(sample_pos)
                    .ok_or(RecoveryError::InvariantFailure)?,
                context
                    .stored_samples
                    .get(stored_pos)
                    .ok_or(RecoveryError::InvariantFailure)?,
            )
        } else {
            (
                context
                    .samples
                    .iter()
                    .find(|sample| sample.sample == mapping.sample)
                    .ok_or(RecoveryError::InvariantFailure)?,
                context
                    .stored_samples
                    .iter()
                    .find(|stored| stored.node_id == mapping.sample)
                    .ok_or(RecoveryError::InvariantFailure)?,
            )
        };
        if sample.context.source != applied.session.source
            || sample.context.scope != applied.session.scope
            || sample.context.session != applied.session.session
            || sample.context.direction != rule.payload_locator.direction
            || sample.context != stored.context
            || sample.session_order != applied.session_order
            || stored.session_order != applied.session_order
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let transformed = applied
            .bytes
            .get(mapping.output_range.start..mapping.output_range.end)
            .ok_or(RecoveryError::InvariantFailure)?;
        let decoded = materialize_decoded_frame_bytes(
            sample.bytes,
            stored.stream_offset,
            transformed,
            mapping.source_range,
            context.raw_directional_run,
        )?;
        frames.push(DecodedFrameOutput {
            context: sample.context.clone(),
            input_node_id: sample.sample,
            seed_sample: applied.seed_sample,
            session_order: applied.session_order,
            transformed_output_sha256: transformed_output_sha256.to_owned(),
            direction_node_id: stored.direction_node_id,
            episode_node_id: stored.episode_node_id,
            stream_offset: decoded.stream_offset,
            candidate_index: context.candidate_index,
            parser_format: rule.parser_format,
            expected_session_orders: context.expected_session_orders.to_vec(),
            payload_range: decoded.payload_range,
            preserved_header_end: decoded.preserved_header_end,
            bytes: decoded.bytes,
        });
    }
    Ok(frames)
}

fn materialize_decoded_frame_bytes(
    sample_bytes: &[u8],
    stream_offset: usize,
    transformed: &[u8],
    source_range: ByteRange,
    raw_directional_run: bool,
) -> Result<DecodedFrameBytes, RecoveryExecutionError> {
    // Raw runs have no observed header; framed records keep their original header
    if raw_directional_run {
        let source_payload = sample_bytes
            .get(source_range.start..source_range.end)
            .ok_or(RecoveryError::InvariantFailure)?;
        let mut bytes = reserve_exact(
            source_payload.len(),
            "decoded relational frame allocation failed",
        )?;
        bytes.extend_from_slice(transformed);
        let payload_end = bytes.len();
        let stream_offset = stream_offset
            .checked_add(source_range.start)
            .ok_or_else(|| invalid_policy("decoded stream offset overflowed"))?;
        Ok(DecodedFrameBytes {
            bytes,
            payload_range: ByteRange {
                start: 0,
                end: payload_end,
            },
            preserved_header_end: None,
            stream_offset,
        })
    } else {
        let mut bytes = reserve_exact(
            sample_bytes.len(),
            "decoded relational frame allocation failed",
        )?;
        bytes.extend_from_slice(sample_bytes);
        let destination = bytes
            .get_mut(source_range.start..source_range.end)
            .ok_or(RecoveryError::InvariantFailure)?;
        destination.copy_from_slice(transformed);
        Ok(DecodedFrameBytes {
            bytes,
            payload_range: source_range,
            preserved_header_end: Some(source_range.start),
            stream_offset,
        })
    }
}

pub(in crate::workbench::recovery_executor::relational) fn validate_accepted_record_schema<
    'digest,
>(
    candidate_index: usize,
    frames: &[DecodedFrameOutput],
    accepted: &AcceptedRecordSchema,
    mut frame_digest: impl FnMut(
        usize,
        &DecodedFrameOutput,
    ) -> Result<Cow<'digest, str>, RecoveryExecutionError>,
) -> Result<(), RecoveryExecutionError> {
    if accepted.frame_indices.is_empty()
        || accepted.frame_indices.len() != accepted.frame_identities.len()
        || accepted.artifact_receipt.output_length.is_none()
        || accepted.artifact_receipt.output_sha256.is_none()
    {
        return Err(invalid_policy(
            "accepted record schema has incomplete frame or artifact evidence",
        ));
    }
    let mut previous_index = None;
    for (frame_index, identity) in accepted
        .frame_indices
        .iter()
        .copied()
        .zip(&accepted.frame_identities)
    {
        if previous_index.is_some_and(|previous| previous >= frame_index) {
            return Err(invalid_policy(
                "accepted record schema frame membership is not strictly ordered",
            ));
        }
        let frame = frames
            .get(frame_index)
            .ok_or_else(|| invalid_policy("accepted record schema references a missing frame"))?;
        // A fresh record parse can supply the same identity without another byte pass
        let frame_bytes_sha256 = frame_digest(frame_index, frame)?;
        validate_accepted_frame_identity(
            identity,
            frame,
            frame_index,
            frame.bytes.len(),
            &frame_bytes_sha256,
        )?;
        if frame.candidate_index != candidate_index
            || frame.parser_format != accepted.artifact_format
        {
            return Err(invalid_policy(
                "accepted record schema does not match its frozen candidate",
            ));
        }
        previous_index = Some(frame_index);
    }
    if accepted
        .artifact_receipt
        .parts
        .iter()
        .any(|part| part.input_index >= accepted.frame_indices.len())
    {
        return Err(invalid_policy(
            "accepted artifact receipt references a missing frame",
        ));
    }
    Ok(())
}

pub(in crate::workbench::recovery_executor::relational) fn validate_accepted_frame_identity(
    identity: &AcceptedFrameIdentity,
    frame: &DecodedFrameOutput,
    frame_index: usize,
    frame_byte_length: usize,
    frame_bytes_sha256: &str,
) -> Result<(), RecoveryExecutionError> {
    if identity.frame_index != frame_index
        || identity.input_node_id != frame.input_node_id
        || identity.context != frame.context
        || identity.session_order != frame.session_order
        || identity.stream_offset != frame.stream_offset
        || identity.frame_byte_length != frame_byte_length
        || identity.frame_byte_length != frame.bytes.len()
        || identity.frame_bytes_sha256 != frame_bytes_sha256
    {
        return Err(invalid_policy(
            "accepted record schema frame identity changed before materialization",
        ));
    }
    Ok(())
}

pub(in crate::workbench::recovery_executor::relational) fn accepted_record_schema_json(
    accepted: &AcceptedRecordSchema,
) -> Value {
    let strategy = match accepted.strategy {
        RecordSchemaStrategy::FixedLayout => "fixed_layout",
        RecordSchemaStrategy::RepeatedBoundaries => "repeated_boundaries",
    };
    json!({
        "schema":&accepted.schema,
        "strategy":strategy,
        "frame_indices":accepted.frame_indices,
        "frame_identities":&accepted.frame_identities,
        "artifact_receipt":&accepted.artifact_receipt,
        "artifact_format":format!("{:?}", accepted.artifact_format),
    })
}

pub(in crate::workbench::recovery_executor) fn aggregate_validator(
    mut policy: ArtifactValidationPolicy,
    input_length: usize,
    zip_expansion_budget: usize,
) -> Result<ArtifactValidator, RecoveryExecutionError> {
    policy.max_input_bytes = policy.max_input_bytes.min(input_length);
    policy.png_limits.max_input_bytes = policy.png_limits.max_input_bytes.min(input_length);
    policy.zip_limits.max_archive_bytes = policy.zip_limits.max_archive_bytes.min(input_length);
    policy.zip_limits.max_entry_expanded_bytes = policy
        .zip_limits
        .max_entry_expanded_bytes
        .min(zip_expansion_budget.max(1));
    policy.zip_limits.max_total_expanded_bytes = policy
        .zip_limits
        .max_total_expanded_bytes
        .min(zip_expansion_budget);
    ArtifactValidator::new(policy)
        .map_err(|source| operational("relational artifact parser policy was rejected", source))
}
