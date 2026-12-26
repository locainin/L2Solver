use super::super::SchemaCacheRestoreContext;
use super::capture::{
    MAX_SELECTOR_WIDTH, MAX_SELECTORS, MAX_VALUES, MAX_WITNESSES, StructuralEvidence,
    StructuralWitness, covers_all, valid_range,
};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError,
    relational::{DecodedFrameOutput, charge_verification, check_cancelled, record_gate::screen},
};
use l2_workbench::{job::Job, recovery::RecoveryError};

pub(in crate::workbench::recovery_executor::relational) fn verify(
    evidence: &StructuralEvidence,
    frames: &[DecodedFrameOutput],
    context: &mut SchemaCacheRestoreContext<'_, '_>,
) -> Result<(), RecoveryExecutionError> {
    if evidence.witnesses.is_empty()
        || evidence.witnesses.len() > MAX_WITNESSES
        || frames.is_empty()
        || evidence.family_selectors.len() > MAX_SELECTORS
    {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    let checks = membership_work(evidence, frames, context)?;
    charge_verification(
        context.work,
        checks,
        "structural membership work limit reached",
    )?;
    for frame in frames {
        check_cancelled(context.job)?;
        let belongs = |session: &l2_workbench::protocol::RelationalSessionId| {
            session.source == frame.context.source
                && session.scope == frame.context.scope
                && session.session == frame.context.session
        };
        let discovery = context.report.discovery_sessions.iter().any(belongs);
        let heldout = context.report.heldout_sessions.iter().any(belongs);
        if discovery == heldout {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
    }
    if evidence.family_selectors.is_empty() {
        if evidence
            .witnesses
            .iter()
            .any(|witness| witness.family || !covers_all(witness, frames.len()))
        {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
    } else {
        let has_uniform = evidence
            .witnesses
            .iter()
            .any(|witness| !witness.family && covers_all(witness, frames.len()));
        // Header-restricted plans may admit one source boundary byte past the policy offset
        if !family_coverage(
            evidence,
            frames,
            context.schema_limits.max_field_offset.saturating_add(1),
            context.job,
            !has_uniform,
        )? {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        verify_training_families(evidence, frames, context)?;
    }
    for witness in &evidence.witnesses {
        verify_witness(witness, frames, context)?;
    }
    Ok(())
}

pub(in crate::workbench::recovery_executor::relational) fn verify_witness(
    witness: &StructuralWitness,
    frames: &[DecodedFrameOutput],
    context: &mut SchemaCacheRestoreContext<'_, '_>,
) -> Result<(), RecoveryExecutionError> {
    if witness.frame_indices.is_empty() || witness.frame_indices.len() > frames.len() {
        return Err(RecoveryError::InvalidCheckpoint.into());
    }
    let index_work = witness
        .frame_indices
        .len()
        .checked_mul(2 * size_of::<usize>())
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    charge_verification(
        context.work,
        index_work,
        "structural index work limit reached",
    )?;
    let mut previous = None;
    for index in witness.frame_indices.iter().copied() {
        check_cancelled(context.job)?;
        if index >= frames.len() || previous.is_some_and(|prior| prior >= index) {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        previous = Some(index);
    }
    screen::verify_checkpoint_schema(witness, frames, context)
}

fn membership_work(
    evidence: &StructuralEvidence,
    frames: &[DecodedFrameOutput],
    context: &SchemaCacheRestoreContext<'_, '_>,
) -> Result<usize, RecoveryExecutionError> {
    let sessions = context
        .report
        .discovery_sessions
        .iter()
        .chain(&context.report.heldout_sessions);
    let mut session_count = 0_usize;
    let mut session_bytes = 0_usize;
    for session in sessions {
        check_cancelled(context.job)?;
        session_count = session_count
            .checked_add(1)
            .ok_or(RecoveryError::InvalidCheckpoint)?;
        session_bytes = session_bytes
            .checked_add(session.source.len())
            .and_then(|bytes| bytes.checked_add(session.scope.len()))
            .and_then(|bytes| bytes.checked_add(size_of::<u64>()))
            .ok_or(RecoveryError::InvalidCheckpoint)?;
    }
    let mut frame_bytes = 0_usize;
    for frame in frames {
        check_cancelled(context.job)?;
        frame_bytes = frame_bytes
            .checked_add(frame.context.source.len())
            .and_then(|bytes| bytes.checked_add(frame.context.scope.len()))
            .and_then(|bytes| bytes.checked_add(size_of::<u64>()))
            .ok_or(RecoveryError::InvalidCheckpoint)?;
    }
    let identities = frame_bytes
        .checked_mul(session_count)
        .and_then(|bytes| {
            session_bytes
                .checked_mul(frames.len())
                .and_then(|other| bytes.checked_add(other))
        })
        .and_then(|bytes| {
            evidence
                .family_selectors
                .len()
                .checked_mul(MAX_VALUES)
                .and_then(|count| count.checked_add(1))
                .and_then(|count| bytes.checked_mul(count))
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let family = frames
        .len()
        .checked_mul(evidence.family_selectors.len())
        .and_then(|count| count.checked_mul(MAX_VALUES))
        .and_then(|count| count.checked_mul(evidence.witnesses.len().checked_add(2)?))
        .and_then(|count| {
            count.checked_mul(MAX_SELECTOR_WIDTH + size_of::<usize>() + session_count)
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let indices = frames
        .len()
        .checked_mul(evidence.witnesses.len())
        .and_then(|count| count.checked_mul(2 * size_of::<usize>()))
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    identities
        .checked_add(family)
        .and_then(|total| total.checked_add(indices))
        .ok_or_else(|| RecoveryError::InvalidCheckpoint.into())
}

fn verify_training_families(
    evidence: &StructuralEvidence,
    frames: &[DecodedFrameOutput],
    context: &SchemaCacheRestoreContext<'_, '_>,
) -> Result<(), RecoveryExecutionError> {
    for selector in &evidence.family_selectors {
        for value in &selector.values {
            let mut first = None;
            let mut independent = false;
            for frame in frames {
                check_cancelled(context.job)?;
                if frame.bytes.get(selector.range.start..selector.range.end)
                    != Some(value.as_slice())
                {
                    continue;
                }
                let is_discovery = context.report.discovery_sessions.iter().any(|session| {
                    session.source == frame.context.source
                        && session.scope == frame.context.scope
                        && session.session == frame.context.session
                });
                if !is_discovery {
                    continue;
                }
                let identity = (
                    &frame.context.source,
                    &frame.context.scope,
                    frame.context.session,
                );
                if first.is_some_and(|previous| previous != identity) {
                    independent = true;
                    break;
                }
                first = Some(identity);
            }
            if !independent {
                return Err(RecoveryError::InvalidCheckpoint.into());
            }
        }
    }
    Ok(())
}

pub(super) fn family_coverage(
    evidence: &StructuralEvidence,
    frames: &[DecodedFrameOutput],
    max_field_offset: usize,
    job: Option<&Job>,
    require_coverage: bool,
) -> Result<bool, RecoveryExecutionError> {
    if evidence.family_selectors.is_empty() {
        return Ok(false);
    }
    for selector in &evidence.family_selectors {
        check_cancelled(job)?;
        if !valid_range(selector.range, max_field_offset)
            || selector.values.is_empty()
            || selector.values.len() > MAX_VALUES
            || selector
                .values
                .iter()
                .any(|value| value.len() != selector.range.end - selector.range.start)
            || selector.values.iter().enumerate().any(|(index, value)| {
                selector
                    .values
                    .iter()
                    .take(index)
                    .any(|prior| prior == value)
            })
        {
            return Ok(false);
        }
        if require_coverage {
            for frame in frames {
                check_cancelled(job)?;
                if frame
                    .bytes
                    .get(selector.range.start..selector.range.end)
                    .is_none_or(|value| !selector.values.iter().any(|saved| saved == value))
                {
                    return Ok(false);
                }
            }
        }
    }
    for witness in &evidence.witnesses {
        if !witness.family {
            if !covers_all(witness, frames.len()) {
                return Ok(false);
            }
            continue;
        }
        let mut matched = false;
        for selector in &evidence.family_selectors {
            for value in &selector.values {
                let mut expected = witness.frame_indices.iter();
                let mut equal = true;
                for (index, frame) in frames.iter().enumerate() {
                    check_cancelled(job)?;
                    if frame.bytes.get(selector.range.start..selector.range.end)
                        == Some(value.as_slice())
                        && expected.next().copied() != Some(index)
                    {
                        equal = false;
                        break;
                    }
                }
                if equal && expected.next().is_none() {
                    matched = true;
                    break;
                }
            }
            if matched {
                break;
            }
        }
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}
