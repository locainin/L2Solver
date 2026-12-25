mod anchor_phase;
mod cursor;
mod domain;
mod evaluate;
mod retention;
mod runner;
mod schedule;
mod state;

#[cfg(test)]
#[path = "../../../../tests/protocol/relational/search/preparation.rs"]
mod preparation_tests;

pub use cursor::{
    RelationalCursorError, RelationalRestoreBudget, RelationalSearchCursor,
    RelationalSearchSession, RelationalSearchStep, prepare_relational_session_partition,
    validate_relational_producer_parameters,
};

use super::super::model::{
    RelationalAppliedOutput, RelationalCandidateEvaluation, RelationalCandidateEvaluationReport,
    RelationalCandidateOutputs, RelationalEvaluationError, RelationalFit, RelationalFitStatus,
    RelationalOperationTemplate, RelationalRecordSample, RelationalTransformCandidate,
    RelationalTransformError, RelationalTransformEvaluationContext,
    RelationalTransformEvaluationOptions, RelationalTransformPlan, RelationalTransformReport,
    RelationalTransformRule, RelationalTransformStatus,
};
#[cfg(test)]
use super::super::model::{
    RelationalCounterReset, RelationalSearchLimit, RelationalTransformLimits,
};
#[cfg(test)]
use super::probe::maximum_full_candidate_work;
use super::{
    history::RelationalReplayHistory,
    input::{
        SessionGroup, build_selector_indexes, partition_sessions, shared_selectors, validate_plan,
    },
    locator::{LocatorCandidate, payload_locators, seed_locators},
    replay::candidate_status,
};
use crate::{job::Job, protocol::RelationalSessionId};
use domain::{
    PayloadFamilyIndex, PayloadHeaderGroup, PayloadRankGroup, RankedLocatorFamily,
    RankedPayloadLocator, SeedHeaderGroup, SeedRankGroup,
};
use retention::build_report;
#[cfg(test)]
use schedule::SCHEDULE_CONSTRUCTIONS;
use schedule::{
    INITIAL_RANK_ORDERED_PAIR_WINDOW, LocatorPairSchedule, PairStreamRow, RankedPairEntry,
};
use state::{
    CandidateEvaluator, CandidateId, CandidateOutcome, CandidateParameters, LocatorPair,
    PreparedSearch, RetainedCandidate, RetentionMode, SearchSettings, SearchState,
    candidate_parameters, locator_pair_overlaps,
};
use std::convert::Infallible;

/// Learn session-relative seed and payload ranges, then apply frozen rules to whole held-out sessions
///
/// Marker bytes and offsets are proposed from discovery sessions only. Each discovered rule reads
/// a new seed from every session and must produce bytes accepted by an exact structural parser.
/// Failed locator and parser checks remain attached to any rule with discovery support
///
/// # Errors
/// Returns an error for invalid samples, unsupported search plans, or canonical derivation errors
pub fn infer_relational_transform_candidates(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
) -> Result<RelationalTransformReport, RelationalTransformError> {
    infer_relational_transform_candidates_with_job(samples, plan, None)
}

/// Discover bounded relational transform candidates while reporting progress and cancellation
///
/// The supplied job remains optional so callers can use deterministic offline analysis without
/// attaching it to a longer recovery run
///
/// # Errors
/// Returns an error for invalid samples, unsupported plans, derivation failures, or cancellation
pub fn infer_relational_transform_candidates_with_job(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
) -> Result<RelationalTransformReport, RelationalTransformError> {
    let mut evaluator =
        |_: &RelationalTransformEvaluationContext<'_>,
         _: &RelationalTransformCandidate,
         _: &[RelationalAppliedOutput],
         _: &[RelationalAppliedOutput]| { Ok::<_, Infallible>(no_candidate_evaluation()) };
    match infer_with_evaluator(
        samples,
        plan,
        job,
        SearchSettings {
            retention_mode: RetentionMode::PerLocatorPair,
            max_retained_output_bytes: 0,
            capture_outputs_for_evaluator: false,
        },
        None,
        &mut evaluator,
    ) {
        Ok(evaluated) => Ok(evaluated.report),
        Err(RelationalEvaluationError::Search(error)) => Err(error),
        Err(RelationalEvaluationError::Evaluator(never)) => match never {},
        Err(RelationalEvaluationError::EvaluatorWorkLimit { .. }) => {
            Err(RelationalTransformError::InvalidPlan(
                "default candidate evaluator exceeded its work allowance",
            ))
        }
    }
}

const fn no_candidate_evaluation() -> RelationalCandidateEvaluation<()> {
    RelationalCandidateEvaluation {
        priority: 0,
        work_bytes: 0,
        assessment: (),
    }
}

/// Evaluate frozen candidates before a bounded priority-based retention step
///
/// The callback sees successful decoded outputs from the same discovery and held-out replay
/// passes. Candidate fit checks preserve each session's pass, contradiction, or unresolved state
/// Reported callback work is charged to the shared limit before retention. Its assessment is stored
/// only for retained candidates, while optional output capture stays within the explicit global
/// byte allowance. Higher priorities replace lower priorities; ties preserve earlier search results
/// Assessment size is caller controlled, so assessments should remain compact
///
/// # Errors
/// Returns search, callback, or evaluator-budget errors
pub fn infer_relational_transform_candidates_with_evaluator<T, E, F>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    options: RelationalTransformEvaluationOptions,
    evaluator: F,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalEvaluationError<E>>
where
    F: FnMut(
        &RelationalTransformEvaluationContext<'_>,
        &RelationalTransformCandidate,
        &[RelationalAppliedOutput],
        &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E>,
{
    infer_relational_transform_candidates_with_evaluator_and_history(
        samples, plan, job, options, None, evaluator,
    )
}

/// Evaluate candidates while reusing conclusive replay results for the same immutable cohort
///
/// A history must be scoped to the exact same input bytes, sample identities, metadata, order,
/// and discovery/held-out grouping. Use a different history for every changed cohort. Widening
/// search limits is supported; incomplete or work-limited replays are never recorded.
/// Successful rules are skipped only when registered after publication.
///
/// # Errors
/// Returns search, callback, or evaluator-budget errors
pub fn infer_relational_transform_candidates_with_evaluator_and_history<T, E, F>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    options: RelationalTransformEvaluationOptions,
    history: Option<&mut RelationalReplayHistory>,
    mut evaluator: F,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalEvaluationError<E>>
where
    F: FnMut(
        &RelationalTransformEvaluationContext<'_>,
        &RelationalTransformCandidate,
        &[RelationalAppliedOutput],
        &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E>,
{
    infer_with_evaluator(
        samples,
        plan,
        job,
        SearchSettings {
            retention_mode: RetentionMode::EvaluatorPriority,
            max_retained_output_bytes: options.max_retained_output_bytes,
            capture_outputs_for_evaluator: true,
        },
        history,
        &mut evaluator,
    )
}

fn infer_with_evaluator<T, E, F: CandidateEvaluator<T, E>>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    settings: SearchSettings,
    mut history: Option<&mut RelationalReplayHistory>,
    evaluator: &mut F,
) -> Result<RelationalCandidateEvaluationReport<T>, RelationalEvaluationError<E>> {
    if let Some(job) = job {
        job.check_cancelled()
            .map_err(RelationalTransformError::from)?;
    }
    let mut check_cancelled =
        || job.map_or(Ok(()), |job| job.check_cancelled().map_err(Into::into));
    validate_plan(plan, &mut check_cancelled)?;
    if settings.max_retained_output_bytes > plan.limits.max_total_bytes {
        return Err(RelationalEvaluationError::Search(
            RelationalTransformError::InvalidPlan(
                "retained evaluator outputs exceed the aggregate byte limit",
            ),
        ));
    }
    let mut prepared = prepare_search(samples, plan, job)?;
    if let Some(history) = history.as_deref_mut() {
        history.prepare(plan.limits);
    }
    let search = search_candidates(
        samples,
        plan,
        job,
        &mut prepared,
        settings,
        history.as_deref_mut(),
        evaluator,
    )?;
    if let Some(history) = history {
        history.finish();
    }
    Ok(build_report(search, prepared, plan.limits)?)
}

fn prepare_search(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
) -> Result<PreparedSearch, RelationalTransformError> {
    let mut check_cancelled =
        || job.map_or(Ok(()), |job| job.check_cancelled().map_err(Into::into));
    let (discovery_groups, heldout_groups) =
        partition_sessions(samples, plan.limits, &mut check_cancelled)?;
    let discovery_sessions = discovery_groups
        .iter()
        .map(|group| group.id.clone())
        .collect();
    let heldout_sessions = heldout_groups
        .iter()
        .map(|group| group.id.clone())
        .collect();
    let discovery_indexes = build_selector_indexes(
        samples,
        &discovery_groups,
        plan.limits,
        &mut check_cancelled,
    )?;
    let common_selectors = shared_selectors(&discovery_indexes, &mut check_cancelled)?;
    let (seed_locators, seed_locators_complete) = seed_locators(
        samples,
        &discovery_groups,
        &discovery_indexes,
        &common_selectors,
        plan.limits,
        &mut check_cancelled,
    )?;
    // Keep the initial absolute domain small enough that anchor discovery can later use
    // its existing share of the locator ceiling
    let initial_absolute_limit = plan
        .limits
        .max_locator_candidates
        .saturating_sub(plan.limits.max_locator_candidates.div_ceil(2));
    let (payload_locators, initial_payloads_complete) = payload_locators(
        samples,
        &discovery_groups,
        &discovery_indexes,
        &common_selectors,
        plan.limits,
        initial_absolute_limit,
        &mut check_cancelled,
    )?;
    Ok(PreparedSearch {
        discovery_sessions,
        heldout_sessions,
        discovery_groups,
        heldout_groups,
        discovery_indexes,
        common_selectors,
        seed_locators,
        payload_locators,
        seed_locators_complete,
        initial_payloads_complete,
        // The final completeness result is set after the anchor allowance is allocated
        absolute_locators_complete: true,
    })
}

fn search_candidates<T, E, F: CandidateEvaluator<T, E>>(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    job: Option<&Job>,
    prepared: &mut PreparedSearch,
    settings: SearchSettings,
    history: Option<&mut RelationalReplayHistory>,
    evaluator: &mut F,
) -> Result<SearchState<T>, RelationalEvaluationError<E>> {
    let mut search = SearchState::new();
    search.prefix_probe_complete = false;
    search.locator_candidates_examined =
        prepared.seed_locators.len() + prepared.payload_locators.len();
    let candidate_parameters = candidate_parameters(plan)?;
    SearchContext {
        samples,
        plan,
        job,
        prepared,
        settings,
        candidate_parameters: &candidate_parameters,
        anchor_work_limit: plan.limits.max_work_bytes,
        anchor_candidate_limit: plan.limits.max_candidates,
        active_work_limit: plan.limits.max_work_bytes,
        active_candidate_limit: plan.limits.max_candidates,
    }
    .search_all(&mut search, history, evaluator)?;
    Ok(search)
}

struct SearchContext<'a, 'bytes> {
    samples: &'a [RelationalRecordSample<'bytes>],
    plan: &'a RelationalTransformPlan,
    job: Option<&'a Job>,
    prepared: &'a mut PreparedSearch,
    settings: SearchSettings,
    candidate_parameters: &'a [CandidateParameters],
    anchor_work_limit: usize,
    anchor_candidate_limit: usize,
    active_work_limit: usize,
    active_candidate_limit: usize,
}

#[cfg(test)]
#[path = "../../../../tests/protocol/relational/search/discovery_unit.rs"]
mod unit_tests;
