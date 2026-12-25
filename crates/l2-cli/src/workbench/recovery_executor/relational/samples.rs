use super::types::{
    RelationalLane, SampleCohort, StoredSample, invalid_policy, operational, reserve_exact,
};
use crate::workbench::recovery_executor::{RecoveryExecutionError, case_input::try_clone_string};
use l2_workbench::{
    evidence::Case,
    protocol::{MessageContext, RelationalTransformLimits},
    recovery::RecoveryError,
};
use std::collections::{HashMap, HashSet};

#[cfg(test)]
pub(super) fn admit_sample_views(
    case: &Case,
    normal: Option<&mut SampleCohort>,
    incremental: Option<(&mut SampleCohort, RelationalTransformLimits)>,
    incoming: &[StoredSample],
    normal_limits: RelationalTransformLimits,
) -> Result<(), RecoveryExecutionError> {
    if let Some(normal) = normal {
        append_framed_samples(
            case,
            normal,
            incoming,
            normal_limits,
            RelationalLane::Normal,
        )?;
    }
    if let Some((incremental, limits)) = incremental {
        append_framed_samples(
            case,
            incremental,
            incoming,
            limits,
            RelationalLane::Incremental,
        )?;
    }
    Ok(())
}

struct ActiveCohortAccounting {
    existing_ids: HashSet<u64>,
    // Track per-session (sample_count, byte_count) for active sessions in O(1) per incoming group
    active_sessions: HashMap<u64, (usize, usize)>,
    active_byte_count: usize,
}

impl ActiveCohortAccounting {
    fn from_cohort(
        case: &Case,
        cohort: &SampleCohort,
        incoming_len: usize,
        lane: RelationalLane,
    ) -> Result<Self, RecoveryExecutionError> {
        let mut existing_ids = HashSet::new();
        existing_ids
            .try_reserve(
                cohort
                    .samples
                    .len()
                    .saturating_add(cohort.omitted_sample_ids.len())
                    .saturating_add(if matches!(lane, RelationalLane::Incremental) {
                        incoming_len
                    } else {
                        0
                    }),
            )
            .map_err(|source| operational("relational sample index allocation failed", source))?;
        let mut active_sessions = HashMap::<u64, (usize, usize)>::new();
        let mut active_byte_count = 0_usize;
        for sample in &cohort.samples {
            existing_ids.insert(sample.node_id);
            if !cohort.incomplete_sessions.contains(&sample.context.session) {
                let bytes = sample_blob_len(case, sample.node_id)
                    .ok_or_else(|| invalid_policy("relational cohort byte count overflowed"))?;
                active_byte_count = active_byte_count
                    .checked_add(bytes)
                    .ok_or_else(|| invalid_policy("relational cohort byte count overflowed"))?;
                if !active_sessions.contains_key(&sample.context.session) {
                    active_sessions.try_reserve(1).map_err(|source| {
                        operational("relational session index allocation failed", source)
                    })?;
                }
                let entry = active_sessions
                    .entry(sample.context.session)
                    .or_insert((0, 0));
                entry.0 = entry
                    .0
                    .checked_add(1)
                    .ok_or_else(|| invalid_policy("relational session sample count overflowed"))?;
                entry.1 = entry
                    .1
                    .checked_add(bytes)
                    .ok_or_else(|| invalid_policy("relational session byte count overflowed"))?;
            }
        }
        existing_ids.extend(cohort.omitted_sample_ids.iter().copied());
        Ok(Self {
            existing_ids,
            active_sessions,
            active_byte_count,
        })
    }
}

fn sample_blob_len(case: &Case, node_id: u64) -> Option<usize> {
    case.node(node_id)
        .and_then(|node| node.blob.as_deref())
        .and_then(|blob_id| case.blob(blob_id))
        .map(|blob| blob.bytes.len())
}

pub(super) fn append_framed_samples(
    case: &Case,
    cohort: &mut SampleCohort,
    incoming: &[StoredSample],
    limits: RelationalTransformLimits,
    lane: RelationalLane,
) -> Result<(), RecoveryExecutionError> {
    let mut accounting = ActiveCohortAccounting::from_cohort(case, cohort, incoming.len(), lane)?;

    // Keep session groups intact so partial input cannot enter a searchable cohort
    let mut cursor = 0_usize;
    while cursor < incoming.len() {
        let session_id = incoming
            .get(cursor)
            .ok_or(RecoveryError::InvariantFailure)?
            .context
            .session;
        let mut end = cursor + 1;
        while incoming
            .get(end)
            .is_some_and(|sample| sample.context.session == session_id)
        {
            end += 1;
        }
        let session_samples = incoming
            .get(cursor..end)
            .ok_or(RecoveryError::InvariantFailure)?;
        append_framed_session(case, cohort, session_samples, &mut accounting, limits, lane)?;
        cursor = end;
    }
    Ok(())
}

fn collect_new_session_samples(
    incoming: &[StoredSample],
    existing_ids: &mut HashSet<u64>,
    lane: RelationalLane,
) -> Result<Vec<StoredSample>, RecoveryExecutionError> {
    let mut new_samples = reserve_exact(
        incoming.len(),
        "relational session sample allocation failed",
    )?;
    for sample in incoming {
        if existing_ids.insert(sample.node_id) {
            let copied = match lane {
                RelationalLane::Normal => sample.clone(),
                RelationalLane::Incremental => {
                    try_clone_stored_sample(sample).map_err(|source| {
                        operational("incremental sample allocation failed", source)
                    })?
                }
            };
            new_samples.push(copied);
        }
    }
    Ok(new_samples)
}

fn append_framed_session(
    case: &Case,
    cohort: &mut SampleCohort,
    incoming: &[StoredSample],
    accounting: &mut ActiveCohortAccounting,
    limits: RelationalTransformLimits,
    lane: RelationalLane,
) -> Result<(), RecoveryExecutionError> {
    let session_id = incoming
        .first()
        .ok_or(RecoveryError::InvariantFailure)?
        .context
        .session;
    let new_samples = collect_new_session_samples(incoming, &mut accounting.existing_ids, lane)?;
    if new_samples.is_empty() {
        return Ok(());
    }

    let (existing_session_samples, existing_session_bytes) = accounting
        .active_sessions
        .get(&session_id)
        .copied()
        .unwrap_or((0, 0));
    let mut new_session_bytes = 0_usize;
    let mut record_too_large = false;
    for sample in &new_samples {
        let Some(bytes) = sample_blob_len(case, sample.node_id) else {
            return Err(invalid_policy("relational session byte count overflowed"));
        };
        new_session_bytes = new_session_bytes
            .checked_add(bytes)
            .ok_or_else(|| invalid_policy("relational session byte count overflowed"))?;
        record_too_large |= bytes > limits.max_record_bytes;
    }
    let next_sample_count = existing_session_samples
        .checked_add(new_samples.len())
        .ok_or_else(|| invalid_policy("relational session sample count overflowed"))?;
    let next_session_bytes = existing_session_bytes
        .checked_add(new_session_bytes)
        .ok_or_else(|| invalid_policy("relational session byte count overflowed"))?;
    let new_session_count = accounting
        .active_sessions
        .len()
        .checked_add(usize::from(
            !accounting.active_sessions.contains_key(&session_id),
        ))
        .ok_or_else(|| invalid_policy("relational session count overflowed"))?;
    let next_total_bytes = accounting
        .active_byte_count
        .checked_add(new_session_bytes)
        .ok_or_else(|| invalid_policy("relational cohort byte count overflowed"))?;
    let exceeds_limits = cohort.incomplete_sessions.contains(&session_id)
        || next_sample_count > limits.max_records_per_session
        || next_session_bytes > limits.max_total_bytes
        || new_session_count > limits.max_sessions
        || next_total_bytes > limits.max_total_bytes
        || record_too_large;
    if exceeds_limits {
        record_omitted_session(cohort, session_id, &new_samples, existing_session_samples)?;
        if let Some((_, removed_bytes)) = accounting.active_sessions.remove(&session_id) {
            accounting.active_byte_count =
                accounting.active_byte_count.saturating_sub(removed_bytes);
        }
        return Ok(());
    }
    cohort
        .samples
        .try_reserve(new_samples.len())
        .map_err(|source| operational("relational cohort sample allocation failed", source))?;
    if !accounting.active_sessions.contains_key(&session_id) {
        accounting
            .active_sessions
            .try_reserve(1)
            .map_err(|source| operational("relational session index allocation failed", source))?;
    }
    cohort.samples.extend(new_samples);
    accounting
        .active_sessions
        .insert(session_id, (next_sample_count, next_session_bytes));
    accounting.active_byte_count = next_total_bytes;
    Ok(())
}

fn try_clone_stored_sample(
    sample: &StoredSample,
) -> Result<StoredSample, std::collections::TryReserveError> {
    Ok(StoredSample {
        node_id: sample.node_id,
        context: MessageContext {
            source: try_clone_string(&sample.context.source)?,
            scope: try_clone_string(&sample.context.scope)?,
            session: sample.context.session,
            direction: sample.context.direction,
        },
        session_order: sample.session_order,
        direction_node_id: sample.direction_node_id,
        episode_node_id: sample.episode_node_id,
        stream_offset: sample.stream_offset,
    })
}

fn record_omitted_session(
    cohort: &mut SampleCohort,
    session_id: u64,
    new_samples: &[StoredSample],
    existing_session_samples: usize,
) -> Result<(), RecoveryExecutionError> {
    cohort
        .incomplete_sessions
        .try_reserve(1)
        .map_err(|source| operational("relational session omission allocation failed", source))?;
    let first_omission = cohort.incomplete_sessions.insert(session_id);
    let mut prior_session_ids = reserve_exact(
        existing_session_samples,
        "relational omitted sample index allocation failed",
    )?;
    prior_session_ids.extend(
        cohort
            .samples
            .iter()
            .filter(|sample| sample.context.session == session_id)
            .map(|sample| sample.node_id),
    );
    cohort
        .omitted_sample_ids
        .try_reserve(prior_session_ids.len().saturating_add(new_samples.len()))
        .map_err(|source| {
            operational("relational omitted sample index allocation failed", source)
        })?;
    cohort.omitted_sample_ids.extend(prior_session_ids);
    cohort
        .omitted_sample_ids
        .extend(new_samples.iter().map(|sample| sample.node_id));
    if first_omission {
        cohort.omitted_sessions = cohort
            .omitted_sessions
            .checked_add(1)
            .ok_or_else(|| invalid_policy("relational omitted-session count overflowed"))?;
        cohort.omitted_samples = cohort
            .omitted_samples
            .checked_add(existing_session_samples)
            .ok_or_else(|| invalid_policy("relational omitted-sample count overflowed"))?;
    }
    cohort.omitted_samples = cohort
        .omitted_samples
        .checked_add(new_samples.len())
        .ok_or_else(|| invalid_policy("relational omitted-sample count overflowed"))?;
    cohort.input_coverage_complete = false;
    Ok(())
}
