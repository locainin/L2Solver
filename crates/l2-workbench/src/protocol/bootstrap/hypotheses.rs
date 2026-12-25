use std::collections::HashSet;

use crate::protocol::{
    ByteRunSample, FramingKind, ProtocolError, ProtocolLimits, boundaries::inferred_hypotheses,
};

const HYPOTHESIS_REPORT_SHARE_DIVISOR: usize = 4;

pub(super) struct HypothesisPlan {
    pub(super) hypotheses: Vec<FramingKind>,
    pub(super) report_hypotheses: Vec<FramingKind>,
    pub(super) discovery_omissions: Vec<usize>,
    pub(super) omitted_hypothesis_details: usize,
    pub(super) per_run_limits: ProtocolLimits,
}

pub(super) fn prepare_hypotheses(
    runs: &[ByteRunSample<'_>],
    discovery_indices: &[usize],
    limits: ProtocolLimits,
) -> Result<HypothesisPlan, ProtocolError> {
    let mut collected = collect_hypotheses(runs, discovery_indices, limits)?;
    append_fixed_size_hypotheses(
        runs,
        discovery_indices,
        limits,
        &mut collected.hypotheses,
        &mut collected.seen,
        &mut collected.omissions,
    )?;
    let hypotheses = collected.hypotheses;
    let discovery_omissions = collected.omissions;
    // Keep a small preview of the search plan while reserving most report space for run details
    let hypothesis_report_share = limits.max_report_bytes / HYPOTHESIS_REPORT_SHARE_DIVISOR;
    let retained_hypothesis_count =
        (hypothesis_report_share / std::mem::size_of::<FramingKind>()).min(hypotheses.len());
    let omitted_hypothesis_details = hypotheses
        .len()
        .checked_sub(retained_hypothesis_count)
        .ok_or(ProtocolError::InvalidLimits)?;
    let report_hypotheses = retained_hypotheses(&hypotheses, retained_hypothesis_count)?;
    let hypothesis_storage = retained_hypothesis_count
        .checked_mul(std::mem::size_of::<FramingKind>())
        .ok_or(ProtocolError::InvalidLimits)?;
    // Divide the remaining detail allowance evenly across discovery and holdout runs
    let per_run_limits = limits_for_one_report(limits, runs.len(), hypothesis_storage)?;
    Ok(HypothesisPlan {
        hypotheses,
        report_hypotheses,
        discovery_omissions,
        omitted_hypothesis_details,
        per_run_limits,
    })
}

fn append_fixed_size_hypotheses(
    runs: &[ByteRunSample<'_>],
    discovery_indices: &[usize],
    limits: ProtocolLimits,
    hypotheses: &mut Vec<FramingKind>,
    seen: &mut HashSet<FramingKind>,
    omissions: &mut [usize],
) -> Result<(), ProtocolError> {
    let Some(first_index) = discovery_indices.first().copied() else {
        return Ok(());
    };
    let first_run = runs
        .get(first_index)
        .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
    let mut sizes = fixed_size_divisors(first_run.bytes.len(), limits.max_message_bytes)?;
    for index in discovery_indices.iter().copied().skip(1) {
        let run = runs
            .get(index)
            .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
        sizes.retain(|size| run.bytes.len() / 2 >= *size && run.bytes.len().is_multiple_of(*size));
    }

    let first_omission_slot = omissions
        .get_mut(first_index)
        .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
    for size in sizes {
        let kind = FramingKind::FixedSize { bytes: size };
        if seen.contains(&kind) {
            continue;
        }
        if hypotheses.len() == limits.max_candidates {
            *first_omission_slot = first_omission_slot
                .checked_add(1)
                .ok_or(ProtocolError::InvalidLimits)?;
            continue;
        }
        hypotheses
            .try_reserve(1)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        seen.try_reserve(1)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        seen.insert(kind.clone());
        hypotheses.push(kind);
    }
    Ok(())
}

fn fixed_size_divisors(
    run_length: usize,
    maximum_message_bytes: usize,
) -> Result<Vec<usize>, ProtocolError> {
    let mut sizes = Vec::new();
    let mut divisor = 1_usize;
    while divisor <= run_length / divisor {
        if run_length.is_multiple_of(divisor) {
            let paired = run_length / divisor;
            if divisor <= maximum_message_bytes && paired >= 2 {
                sizes
                    .try_reserve(1)
                    .map_err(|_| ProtocolError::AllocationFailed)?;
                sizes.push(divisor);
            }
            if paired <= maximum_message_bytes && divisor >= 2 {
                sizes
                    .try_reserve(1)
                    .map_err(|_| ProtocolError::AllocationFailed)?;
                sizes.push(paired);
            }
        }
        divisor = divisor.checked_add(1).ok_or(ProtocolError::InvalidLimits)?;
    }
    sizes.sort_unstable();
    sizes.dedup();
    Ok(sizes)
}

struct CollectedHypotheses {
    hypotheses: Vec<FramingKind>,
    seen: HashSet<FramingKind>,
    omissions: Vec<usize>,
}

fn collect_hypotheses(
    runs: &[ByteRunSample<'_>],
    discovery_indices: &[usize],
    limits: ProtocolLimits,
) -> Result<CollectedHypotheses, ProtocolError> {
    let mut hypotheses = Vec::new();
    let mut seen = HashSet::new();
    let mut omissions = Vec::new();
    omissions
        .try_reserve_exact(runs.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    omissions.resize(runs.len(), 0);
    for index in discovery_indices {
        let run = runs
            .get(*index)
            .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
        let (inferred, inferred_omissions) =
            inferred_hypotheses(run.bytes, limits.max_prefix_offset, limits.max_candidates)?;
        let mut omitted_for_run = inferred_omissions;

        for candidate in inferred {
            if seen.contains(&candidate) {
                continue;
            }
            if hypotheses.len() == limits.max_candidates {
                omitted_for_run = omitted_for_run
                    .checked_add(1)
                    .ok_or(ProtocolError::InvalidLimits)?;
            } else {
                hypotheses
                    .try_reserve(1)
                    .map_err(|_| ProtocolError::AllocationFailed)?;
                seen.try_reserve(1)
                    .map_err(|_| ProtocolError::AllocationFailed)?;
                seen.insert(candidate.clone());
                hypotheses.push(candidate);
            }
        }
        let slot = omissions
            .get_mut(*index)
            .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
        *slot = omitted_for_run;
    }

    if hypotheses.is_empty() {
        return Err(ProtocolError::NoFramingCandidates);
    }
    Ok(CollectedHypotheses {
        hypotheses,
        seen,
        omissions,
    })
}

fn retained_hypotheses(
    hypotheses: &[FramingKind],
    retained_count: usize,
) -> Result<Vec<FramingKind>, ProtocolError> {
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(retained_count)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    retained.extend(hypotheses.iter().take(retained_count).cloned());
    Ok(retained)
}

fn limits_for_one_report(
    mut limits: ProtocolLimits,
    run_count: usize,
    hypothesis_storage: usize,
) -> Result<ProtocolLimits, ProtocolError> {
    let remaining_report_bytes = limits
        .max_report_bytes
        .checked_sub(hypothesis_storage)
        .ok_or(ProtocolError::InvalidLimits)?;
    let per_run_report_bytes = remaining_report_bytes
        .checked_div(run_count)
        .ok_or(ProtocolError::InvalidLimits)?;
    limits.max_report_bytes = per_run_report_bytes.max(1);
    Ok(limits)
}
