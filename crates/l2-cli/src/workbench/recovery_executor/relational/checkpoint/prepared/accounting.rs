use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError,
    relational::{
        PreparedRelationalCohort, StoredSample, charge_verification, check_cancelled,
        checkpoint::RelationalProgress, operational,
    },
};
use l2_workbench::{
    protocol::{
        RelationalCoordinateBasis, RelationalCursorError, RelationalRestoreBudget,
        RelationalTransformError, RelationalTransformPlan, RelationalTransformReport,
        RelationalTransformRule,
    },
    recovery::RecoveryError,
};
use serde_json::Value;
use std::{collections::BTreeSet, mem::size_of_val};

pub(super) fn report_workspace_needed(
    cohort: &PreparedRelationalCohort,
    maximum_sessions: usize,
    plan: &RelationalTransformPlan,
) -> Result<usize, RecoveryExecutionError> {
    let key = &cohort.context.key;
    let strings = [
        key.source_id.len(),
        key.scope_json.len(),
        key.endpoints_json.len(),
        key.framing_rule_json.len(),
        key.schema_json.len(),
    ]
    .into_iter()
    .try_fold(0_usize, usize::checked_add)
    .ok_or(RecoveryError::InvalidCheckpoint)?;
    let entries = [
        cohort.context.sample_node_ids.len(),
        maximum_sessions,
        plan.parser_formats.len(),
        plan.counter_widths.len(),
        plan.counter_byte_orders.len(),
        plan.seed_orders.len(),
        plan.initial_counters.len(),
        plan.counter_resets.len(),
    ]
    .into_iter()
    .try_fold(0_usize, usize::checked_add)
    .ok_or(RecoveryError::InvalidCheckpoint)?;
    entries
        .checked_mul(16 * size_of::<Value>())
        .and_then(|bytes| bytes.checked_add(strings.checked_mul(8)?))
        .and_then(|bytes| bytes.checked_add(64 * 1024))
        .ok_or_else(|| RecoveryError::InvalidCheckpoint.into())
}

pub(super) fn plan_clone_bytes(
    plan: &RelationalTransformPlan,
) -> Result<usize, RecoveryExecutionError> {
    let vectors = [
        size_of_val(plan.parser_formats.as_slice()),
        size_of_val(plan.counter_widths.as_slice()),
        size_of_val(plan.counter_byte_orders.as_slice()),
        size_of_val(plan.seed_orders.as_slice()),
        size_of_val(plan.initial_counters.as_slice()),
        size_of_val(plan.counter_resets.as_slice()),
    ];
    vectors
        .into_iter()
        .try_fold(size_of::<RelationalTransformPlan>(), usize::checked_add)
        .and_then(|bytes| bytes.checked_mul(4))
        .ok_or_else(|| RecoveryError::InvalidCheckpoint.into())
}

pub(super) fn charge_context_comparisons(
    executor: &Executor<'_>,
    progress: &RelationalProgress,
    work: &mut RelationalRestoreBudget,
) -> Result<(), RecoveryExecutionError> {
    let contexts = executor
        .relational_discoveries
        .get(&progress.candidate_id)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    if progress.prepared.len() > contexts.len() {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    charge(
        work,
        progress
            .prepared
            .len()
            .checked_mul(size_of::<[usize; 8]>())
            .ok_or(RecoveryError::InvalidCheckpoint)?,
    )?;
    let job = executor.job.as_ref().map(|progress| &progress.job);
    for cohort in &progress.prepared {
        check_cancelled(job)?;
        let context = &cohort.context;
        let key = &context.key;
        let mut bytes = context
            .sample_node_ids
            .len()
            .checked_mul(size_of::<u64>())
            .and_then(|bytes| {
                bytes.checked_add(
                    context
                        .samples
                        .len()
                        .checked_mul(size_of::<StoredSample>())?,
                )
            })
            .ok_or(RecoveryError::InvalidCheckpoint)?;
        for length in [
            key.source_id.len(),
            key.scope_json.len(),
            key.endpoints_json.len(),
            key.framing_rule_json.len(),
            key.schema_json.len(),
        ] {
            bytes = bytes
                .checked_add(length)
                .ok_or(RecoveryError::InvalidCheckpoint)?;
        }
        charge(work, bytes)?;
        for (index, sample) in context.samples.iter().enumerate() {
            if index.is_multiple_of(256) {
                check_cancelled(job)?;
            }
            let bytes = sample
                .context
                .source
                .len()
                .checked_add(sample.context.scope.len())
                .ok_or(RecoveryError::InvalidCheckpoint)?;
            charge(work, bytes)?;
        }
    }
    Ok(())
}

pub(super) fn find_positive<'a>(
    value: &'a Value,
    field: &str,
    index: usize,
    first: &str,
    second: &str,
) -> Result<Option<&'a Value>, RecoveryExecutionError> {
    let entries = value
        .get(field)
        .and_then(Value::as_array)
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let mut matched = entries.iter().filter(|entry| {
        entry
            .get("candidate_index")
            .and_then(Value::as_u64)
            .and_then(|id| usize::try_from(id).ok())
            == Some(index)
            && (entry.get(first) == Some(&Value::Bool(true))
                || entry.get(second) == Some(&Value::Bool(true))
                || (field == "application_evidence_checks"
                    && matches!(
                        entry.get("status").and_then(Value::as_str),
                        Some("artifact_validated" | "structurally_supported")
                    )))
    });
    let first = matched.next();
    if matched.next().is_some() {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    Ok(first)
}

pub(super) fn verify_published(
    cohort: &PreparedRelationalCohort,
    report: &RelationalTransformReport,
) -> Result<(), RecoveryExecutionError> {
    if !cohort.history_used {
        return if cohort.published_rules.is_empty() {
            Ok(())
        } else {
            Err(RecoveryError::InvalidCheckpoint.into())
        };
    }
    let sessions = report
        .discovery_sessions
        .iter()
        .chain(&report.heldout_sessions)
        .map(|session| session.session)
        .collect::<BTreeSet<_>>();
    let mut published = cohort.published_rules.iter();
    for (index, rule) in &cohort.producer_rules {
        let Some(output) = cohort
            .outputs
            .iter()
            .find(|output| output.candidate_index == *index)
        else {
            continue;
        };
        let actual = output.session_ids.iter().copied().collect::<BTreeSet<_>>();
        if !sessions.is_empty()
            && actual == sessions
            && output.session_ids.len() == sessions.len()
            && published.next() != Some(rule)
        {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
    }
    if published.next().is_some() {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    Ok(())
}

pub(super) fn charge(
    work: &mut RelationalRestoreBudget,
    bytes: usize,
) -> Result<(), RecoveryExecutionError> {
    charge_verification(work, bytes, "saved cohort verification work limit reached")
}

pub(super) fn cursor_error(
    error: RelationalCursorError<std::convert::Infallible>,
) -> RecoveryExecutionError {
    match error {
        RelationalCursorError::InvalidCheckpoint
        | RelationalCursorError::Search(
            RelationalTransformError::InvalidPlan(_)
            | RelationalTransformError::InvalidInput(_)
            | RelationalTransformError::RecordTooLarge { .. }
            | RelationalTransformError::TotalBytesTooLarge { .. }
            | RelationalTransformError::TooManySessions { .. }
            | RelationalTransformError::TooManyRecords { .. },
        ) => RecoveryError::InvalidCheckpoint.into(),
        RelationalCursorError::Search(RelationalTransformError::Job(error)) => error.into(),
        error => operational("saved relational verification failed", error),
    }
}

pub(super) fn membership_work(
    cohort: &PreparedRelationalCohort,
    canonical: &RelationalTransformReport,
    value: &Value,
) -> Result<usize, RecoveryExecutionError> {
    let report_entries = [
        "application_evidence_checks",
        "aggregate_parser_checks",
        "retained_rules",
    ]
    .iter()
    .try_fold(0_usize, |total, key| {
        total.checked_add(value.get(*key)?.as_array()?.len())
    })
    .ok_or(RecoveryError::InvalidCheckpoint)?;
    let sessions = canonical
        .discovery_sessions
        .len()
        .checked_add(canonical.heldout_sessions.len())
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let maximum_context = cohort
        .context
        .samples
        .iter()
        .try_fold(0_usize, |longest, sample| {
            Some(
                longest.max(
                    sample
                        .context
                        .source
                        .len()
                        .checked_add(sample.context.scope.len())?,
                ),
            )
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let maximum_markers = cohort
        .producer_rules
        .iter()
        .map(|(_, rule)| rule)
        .chain(&cohort.published_rules)
        .try_fold(0_usize, |longest, rule| {
            Some(
                longest.max(
                    rule.seed_locator
                        .marker
                        .len()
                        .checked_add(rule.payload_locator.marker.len())?,
                ),
            )
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let scans = report_entries
        .checked_add(cohort.outputs.len())
        .and_then(|count| count.checked_add(cohort.decoded_frames.len()))
        .and_then(|count| count.checked_add(cohort.accepted_schemas.len()))
        .and_then(|count| count.checked_add(cohort.structural_evidence.len()))
        .and_then(|count| count.checked_add(sessions.checked_mul(sessions)?))
        .and_then(|count| count.checked_add(cohort.published_rules.len()))
        .and_then(|count| count.checked_mul(cohort.producer_rules.len().saturating_add(1)))
        .and_then(|count| {
            count.checked_mul(
                maximum_context
                    .checked_add(maximum_markers)?
                    .checked_add(size_of::<[usize; 8]>())?,
            )
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    cohort
        .decoded_frames
        .iter()
        .try_fold(scans, |total, frame| {
            total
                .checked_add(frame.bytes.len())?
                .checked_add(
                    frame
                        .expected_session_orders
                        .len()
                        .checked_mul(size_of::<u64>())?,
                )?
                .checked_add(frame.transformed_output_sha256.len())
        })
        .ok_or_else(|| RecoveryError::InvalidCheckpoint.into())
}

pub(super) fn validate_locator_limits(
    rule: &RelationalTransformRule,
    plan: &RelationalTransformPlan,
) -> Result<(), RecoveryExecutionError> {
    let limits = plan.limits;
    let seed = &rule.seed_locator;
    let payload = &rule.payload_locator;
    if seed.coordinate_basis != RelationalCoordinateBasis::MessageStartV1
        || seed
            .value_length
            .is_none_or(|length| length == 0 || length > limits.max_seed_bytes)
        || seed.value_offset > limits.max_locator_offset
        || payload.value_offset > limits.max_locator_offset
        || payload.value_length.is_some()
        || payload.declared_length.is_some()
        || [seed, payload].iter().any(|locator| {
            locator.marker.is_empty()
                || locator.marker.len() > limits.max_marker_bytes
                || locator.marker_offset > limits.max_marker_offset
        })
    {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    Ok(())
}
