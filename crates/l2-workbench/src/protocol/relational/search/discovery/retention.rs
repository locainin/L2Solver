use super::super::super::model::{
    RelationalAppliedOutput, RelationalCandidateEvaluationReport, RelationalCandidateOutputs,
    RelationalRetainedEvaluation, RelationalSearchLimit, RelationalTransformCandidate,
    RelationalTransformError, RelationalTransformLimits, RelationalTransformReport,
};
use super::state::{
    CandidateRetention, PreparedSearch, RETAINED_LOCATOR_PAIR_TARGET, RetainedCandidate,
    RetentionMode, SearchSettings, SearchState, checked_inc, reserve_exact_vec, reserve_vec,
};
use crate::protocol::HoldoutBasis;

pub(super) fn retain_candidate<T>(
    search: &mut SearchState<T>,
    retained: CandidateRetention<T>,
    limits: RelationalTransformLimits,
    settings: SearchSettings,
) -> Result<(), RelationalTransformError> {
    let decision = retention_decision(
        search,
        &retained.candidate,
        retained.evaluation.priority,
        limits,
        settings.retention_mode,
    )?;
    match decision {
        RetentionDecision::Omit => {
            omit_retained_candidate(search)?;
            return Ok(());
        }
        RetentionDecision::Append => reserve_vec(&mut search.candidates, 1)?,
        RetentionDecision::Replace(index) => {
            evict_retained_candidate(search, index)?;
            omit_retained_candidate(search)?;
        }
    }
    let output_capture = capture_candidate_outputs(
        search,
        retained.discovery_outputs,
        retained.heldout_outputs,
        settings.max_retained_output_bytes,
    )?;
    search.candidates.push(RetainedCandidate {
        candidate: retained.candidate,
        priority: retained.evaluation.priority,
        assessment: retained.evaluation.assessment,
        outputs: output_capture.outputs,
        captured_output_bytes: output_capture.captured_bytes,
        output_capture_omitted: output_capture.omitted,
        search_order: retained.search_order,
    });
    if output_capture.omitted {
        checked_inc(
            &mut search.output_capture_omissions,
            1,
            "retained evaluator omission count overflowed",
        )?;
    }
    Ok(())
}

enum RetentionDecision {
    Append,
    Replace(usize),
    Omit,
}

fn retention_decision<T>(
    search: &SearchState<T>,
    candidate: &RelationalTransformCandidate,
    priority: u8,
    limits: RelationalTransformLimits,
    retention_mode: RetentionMode,
) -> Result<RetentionDecision, RelationalTransformError> {
    match retention_mode {
        RetentionMode::PerLocatorPair => {
            let per_pair_limit = limits
                .max_retained_candidates
                .div_ceil(RETAINED_LOCATOR_PAIR_TARGET);
            let retained_for_pair = search
                .candidates
                .iter()
                .filter(|retained| {
                    retained.candidate.rule.seed_locator == candidate.rule.seed_locator
                        && retained.candidate.rule.payload_locator == candidate.rule.payload_locator
                })
                .count();
            if search.candidates.len() < limits.max_retained_candidates
                && retained_for_pair < per_pair_limit
            {
                Ok(RetentionDecision::Append)
            } else {
                Ok(RetentionDecision::Omit)
            }
        }
        RetentionMode::EvaluatorPriority => {
            if search.candidates.len() < limits.max_retained_candidates {
                Ok(RetentionDecision::Append)
            } else {
                // Equal-priority ties choose the newest entry so earlier candidates remain stable
                let Some((lowest_index, lowest_priority)) = search
                    .candidates
                    .iter()
                    .enumerate()
                    .fold(None, |lowest, (index, retained)| match lowest {
                        Some((_, priority)) if priority < retained.priority => lowest,
                        Some((_, priority)) if priority > retained.priority => {
                            Some((index, retained.priority))
                        }
                        _ => Some((index, retained.priority)),
                    })
                else {
                    return Err(RelationalTransformError::InvalidPlan(
                        "retained candidate cap is full without retained candidates",
                    ));
                };
                if priority <= lowest_priority {
                    Ok(RetentionDecision::Omit)
                } else {
                    Ok(RetentionDecision::Replace(lowest_index))
                }
            }
        }
    }
}

fn evict_retained_candidate<T>(
    search: &mut SearchState<T>,
    index: usize,
) -> Result<(), RelationalTransformError> {
    let removed = search
        .candidates
        .get(index)
        .ok_or(RelationalTransformError::InvalidPlan(
            "retained replacement index is unavailable",
        ))?;
    let captured_output_bytes = removed.captured_output_bytes;
    let output_capture_omitted = removed.output_capture_omitted;
    search.candidates.remove(index);
    search.output_bytes_retained = search
        .output_bytes_retained
        .checked_sub(captured_output_bytes)
        .ok_or(RelationalTransformError::InvalidPlan(
            "retained evaluator output accounting underflowed",
        ))?;
    if output_capture_omitted {
        search.output_capture_omissions = search.output_capture_omissions.checked_sub(1).ok_or(
            RelationalTransformError::InvalidPlan(
                "retained evaluator omission accounting underflowed",
            ),
        )?;
    }
    Ok(())
}

struct OutputCapture {
    outputs: Option<RelationalCandidateOutputs>,
    captured_bytes: usize,
    omitted: bool,
}

fn capture_candidate_outputs<T>(
    search: &mut SearchState<T>,
    discovery_outputs: Vec<RelationalAppliedOutput>,
    heldout_outputs: Vec<RelationalAppliedOutput>,
    max_retained_output_bytes: usize,
) -> Result<OutputCapture, RelationalTransformError> {
    let output_bytes = discovery_outputs
        .iter()
        .chain(&heldout_outputs)
        .try_fold(0_usize, |total, output| {
            total.checked_add(output.bytes.len())
        })
        .ok_or(RelationalTransformError::InvalidPlan(
            "retained evaluator output length overflowed",
        ))?;
    let remaining_output_bytes =
        max_retained_output_bytes.saturating_sub(search.output_bytes_retained);
    if max_retained_output_bytes == 0 || output_bytes > remaining_output_bytes {
        return Ok(OutputCapture {
            outputs: None,
            captured_bytes: 0,
            omitted: max_retained_output_bytes > 0,
        });
    }
    // Only selected candidates own captured bytes after this point
    checked_inc(
        &mut search.output_bytes_retained,
        output_bytes,
        "retained evaluator output accounting overflowed",
    )?;
    Ok(OutputCapture {
        outputs: Some(RelationalCandidateOutputs {
            discovery: discovery_outputs,
            heldout: heldout_outputs,
        }),
        captured_bytes: output_bytes,
        omitted: false,
    })
}

fn omit_retained_candidate<T>(search: &mut SearchState<T>) -> Result<(), RelationalTransformError> {
    checked_inc(
        &mut search.omitted_candidates,
        1,
        "omitted relational candidate count overflowed",
    )?;
    search.record_limit(RelationalSearchLimit::RetainedCandidates);
    Ok(())
}

pub(super) fn stop_for_work_limit<T>(
    search: &mut SearchState<T>,
    one_candidate_omitted: bool,
) -> Result<(), RelationalTransformError> {
    search.stop(RelationalSearchLimit::WorkBytes);
    if one_candidate_omitted {
        checked_inc(
            &mut search.omitted_candidates,
            1,
            "omitted relational candidate count overflowed",
        )?;
    }
    search.omitted_candidates_exact = false;
    Ok(())
}

pub(super) fn build_report<T>(
    mut search: SearchState<T>,
    prepared: PreparedSearch,
    limits: RelationalTransformLimits,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalTransformError> {
    // Replacement appends newer candidates, so restore search order once for the final report
    search
        .candidates
        .sort_unstable_by_key(|retained| retained.search_order);
    let mut candidates = Vec::new();
    reserve_exact_vec(&mut candidates, search.candidates.len())?;
    let mut evaluations = Vec::new();
    reserve_exact_vec(&mut evaluations, search.candidates.len())?;
    for retained in search.candidates {
        candidates.push(retained.candidate);
        evaluations.push(RelationalRetainedEvaluation {
            assessment: retained.assessment,
            outputs: retained.outputs,
        });
    }
    Ok(RelationalCandidateEvaluationReport {
        report: RelationalTransformReport {
            split_basis: HoldoutBasis::CompleteSessions,
            discovery_sessions: prepared.discovery_sessions,
            heldout_sessions: prepared.heldout_sessions,
            candidates,
            candidates_examined: search.candidates_examined,
            equivalent_candidate_aliases: search.equivalent_candidate_aliases,
            omitted_candidates: search.omitted_candidates,
            omitted_candidates_exact: search.omitted_candidates_exact,
            candidate_limit_remaining: limits
                .max_candidates
                .saturating_sub(search.candidates_examined),
            locator_candidates_examined: search.locator_candidates_examined,
            prefix_probe_hypotheses_examined: search.prefix_probe_hypotheses_examined,
            prefix_probes_examined: search.prefix_probes_examined,
            prefix_probe_cache_reuses: search.prefix_probe_cache_reuses,
            prefix_probe_candidates_with_novelty: search.prefix_probe_candidates_with_novelty,
            prefix_probe_work_bytes: search.prefix_probe_work_bytes,
            prefix_probe_complete: search.prefix_probe_complete,
            locator_candidate_limit_remaining: limits
                .max_locator_candidates
                .saturating_mul(2)
                .saturating_sub(search.locator_candidates_examined),
            work_bytes: search.work_bytes,
            work_bytes_remaining: limits.max_work_bytes.saturating_sub(search.work_bytes),
            search_exhaustive_within_plan: search.search_exhaustive,
            search_limits: search.search_limits,
            search_limit: search.search_limit,
        },
        evaluations,
        history_reused_rejections: search.history_reused_rejections,
        history_reused_published: search.history_reused_published,
        history_recording_omissions: search.history_recording_omissions,
        output_bytes_retained: search.output_bytes_retained,
        output_capture_omissions: search.output_capture_omissions,
        output_capture_complete: search.output_capture_omissions == 0,
    })
}
