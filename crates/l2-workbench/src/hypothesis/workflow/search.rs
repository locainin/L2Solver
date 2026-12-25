use super::super::{CandidateStatus, SearchPlan, search_with_limits};
use super::{
    FrameSearch, FrameSearchOutcome, WorkflowError, WorkflowLimits, WorkflowPlan,
    model::{AssessmentBuilder, EvidenceKey, WorkflowBudget},
};
use crate::protocol::MessageRecord;
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct SearchOutput {
    pub(super) searches: Vec<FrameSearch>,
    pub(super) assessments: BTreeMap<String, AssessmentBuilder>,
    pub(super) omitted_searches: usize,
}

pub(super) fn search_discovery_frames(
    frames: &[MessageRecord],
    discovery: &BTreeSet<u32>,
    plan: &WorkflowPlan,
    limits: WorkflowLimits,
    budget: &mut WorkflowBudget,
) -> Result<SearchOutput, WorkflowError> {
    let mut searches = Vec::new();
    let mut assessments = BTreeMap::<String, AssessmentBuilder>::new();
    let mut omitted_searches = 0_usize;
    for (frame_index, frame) in frames.iter().enumerate() {
        let session = u32::try_from(frame.context.session).map_err(|_| {
            WorkflowError::InvalidPlan("message context has an invalid session identity")
        })?;
        if !discovery.contains(&session) {
            continue;
        }
        let outcome = search_frame(frame, plan, limits, budget)?;
        if matches!(&outcome, FrameSearchOutcome::ResultBudgetExceeded { .. }) {
            omitted_searches =
                omitted_searches
                    .checked_add(1)
                    .ok_or(WorkflowError::InvalidPlan(
                        "omitted search count overflowed",
                    ))?;
        }
        record_candidate_assessments(frame_index, frame, &outcome, &mut assessments)?;
        searches.push(FrameSearch {
            frame_index,
            outcome,
        });
    }
    Ok(SearchOutput {
        searches,
        assessments,
        omitted_searches,
    })
}

fn search_frame(
    frame: &MessageRecord,
    plan: &WorkflowPlan,
    limits: WorkflowLimits,
    budget: &mut WorkflowBudget,
) -> Result<FrameSearchOutcome, WorkflowError> {
    if frame.bytes.len() > limits.search.max_input_bytes {
        Ok(FrameSearchOutcome::InputTooLarge {
            length: frame.bytes.len(),
            maximum: limits.search.max_input_bytes,
        })
    } else if budget.remaining_work_bytes == 0 {
        Ok(FrameSearchOutcome::WorkBudgetExceeded {
            length: frame.bytes.len(),
            remaining: budget.remaining_work_bytes,
        })
    } else if result_budget_cannot_fit_search(plan, limits, budget.remaining_result_rows) {
        Ok(FrameSearchOutcome::ResultBudgetExceeded {
            length: frame.bytes.len(),
            remaining: budget.remaining_result_rows,
        })
    } else {
        completed_search(frame, plan, limits, budget)
    }
}

fn completed_search(
    frame: &MessageRecord,
    plan: &WorkflowPlan,
    limits: WorkflowLimits,
    budget: &mut WorkflowBudget,
) -> Result<FrameSearchOutcome, WorkflowError> {
    let mut effective_plan = plan.search_plan.clone();
    let mut search_limits = limits.search;
    search_limits.max_work_bytes = budget.remaining_work_bytes;
    // Reserve output rows for configured key checks across all expandable BFS depths
    let (candidate_limit, key_test_limit) = effective_row_limits(
        &effective_plan,
        search_limits.max_key_tests,
        budget.remaining_result_rows,
    );
    effective_plan.max_candidates = candidate_limit;
    search_limits.max_key_tests = key_test_limit;
    let report = search_with_limits(&frame.bytes, &effective_plan, search_limits)?;
    budget.charge_work(report.work_bytes)?;
    let row_count = report
        .candidates
        .len()
        .checked_add(report.key_tests.len())
        .ok_or(WorkflowError::InvalidPlan(
            "workflow search result-row count overflowed",
        ))?;
    budget.retain_rows(row_count)?;
    Ok(FrameSearchOutcome::Completed {
        report: Box::new(report),
    })
}

fn record_candidate_assessments(
    frame_index: usize,
    frame: &MessageRecord,
    outcome: &FrameSearchOutcome,
    assessments: &mut BTreeMap<String, AssessmentBuilder>,
) -> Result<(), WorkflowError> {
    if let FrameSearchOutcome::Completed { report } = outcome {
        for candidate in &report.candidates {
            if candidate.status != CandidateStatus::ConstraintsSatisfied {
                continue;
            }
            let recipe_sha256 = crate::hashing::sha256_json(&candidate.recipe)?;
            let key = format!("{recipe_sha256}:{}", serde_json::to_string(&frame.framing)?);
            let builder = assessments.entry(key).or_insert_with(|| AssessmentBuilder {
                recipe_sha256,
                recipe: candidate.recipe.clone(),
                framing: frame.framing.clone(),
                discovery_evidence: Vec::new(),
                evidence_keys: BTreeSet::new(),
            });
            if builder
                .evidence_keys
                .insert(EvidenceKey::from_message(frame))
            {
                builder.discovery_evidence.push(frame_index);
            }
        }
    }
    Ok(())
}

fn result_budget_cannot_fit_search(
    plan: &WorkflowPlan,
    limits: WorkflowLimits,
    remaining_rows: usize,
) -> bool {
    remaining_rows == 0
        || (remaining_rows == 1
            && configured_key_test_count(&plan.search_plan).min(limits.search.max_key_tests) != 0)
}

fn configured_key_test_count(plan: &SearchPlan) -> usize {
    plan.families
        .iter()
        .filter_map(|family| match family {
            super::super::Family::KnownPlaintextXor { key_lengths, .. } => Some(key_lengths.len()),
            _ => None,
        })
        .fold(0, usize::saturating_add)
}

fn effective_row_limits(
    plan: &SearchPlan,
    configured_max_key_tests: usize,
    remaining_result_rows: usize,
) -> (usize, usize) {
    let per_node = configured_key_test_count(plan);
    if per_node == 0 || plan.max_depth == 0 {
        return (
            plan.max_candidates.min(remaining_result_rows),
            configured_max_key_tests,
        );
    }
    let max_expandable = if plan.max_depth == 1 {
        1
    } else {
        plan.max_candidates
    };
    let possible_key_tests = per_node
        .saturating_mul(max_expandable)
        .min(configured_max_key_tests);
    if plan.max_candidates.saturating_add(possible_key_tests) <= remaining_result_rows {
        return (plan.max_candidates, configured_max_key_tests);
    }
    // When rows are constrained, keep at least one baseline candidate while sharing rows across depths
    let max_candidates = if plan.max_depth == 1 {
        let reserved_key_tests = possible_key_tests.min(remaining_result_rows.saturating_sub(1));
        plan.max_candidates
            .min(remaining_result_rows.saturating_sub(reserved_key_tests))
    } else {
        let proportional = remaining_result_rows / per_node.saturating_add(1);
        let after_key_cap = remaining_result_rows.saturating_sub(configured_max_key_tests);
        proportional
            .max(after_key_cap)
            .clamp(1, plan.max_candidates)
    };
    let max_key_tests =
        configured_max_key_tests.min(remaining_result_rows.saturating_sub(max_candidates));
    (max_candidates, max_key_tests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{derivation::Constraint, hypothesis::Family};

    #[test]
    fn multi_depth_plan_does_not_clamp_key_tests_to_depth_zero_count() {
        let plan = SearchPlan {
            families: vec![
                Family::Hex,
                Family::KnownPlaintextXor {
                    offset: 0,
                    bytes: b"hi".to_vec(),
                    key_lengths: vec![1],
                },
            ],
            constraints: vec![Constraint::Prefix {
                bytes: b"hi".to_vec(),
            }],
            max_depth: 2,
            max_candidates: 16,
        };
        let (candidates, key_tests) = effective_row_limits(&plan, 64, 100);
        assert_eq!(candidates, 16);
        assert_eq!(key_tests, 64);

        let (tight_candidates, tight_key_tests) = effective_row_limits(&plan, 64, 10);
        assert!(tight_candidates >= 1);
        assert!(tight_candidates + tight_key_tests <= 10);
        assert!(tight_key_tests >= 2);
    }
}
