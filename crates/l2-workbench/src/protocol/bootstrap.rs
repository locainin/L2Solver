mod hypotheses;

use serde::Serialize;
use std::{
    collections::HashSet,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{
    BoundaryExtractionReport, BoundaryStatus, ByteRunSample, FramingKind, HoldoutBasis,
    MessageRole, MessageSample, ProtocolError, ProtocolLimits,
    boundaries::{extract_boundaries_with_statuses, validate_run_fields},
    sampling::{SampleSplit, split_indices, validate_limits},
};
use hypotheses::prepare_hypotheses;

const LIMITATIONS: [&str; 4] = [
    "Bootstrap hypotheses interpret supplied contiguous runs and do not establish a protocol grammar",
    "Fixed-size hypotheses tile every discovery run into at least two frames and may fit coincidental bytes",
    "Contextual discovery and holdout sets contain complete source, scope, and session groups",
    "Retained ranges, candidate hypotheses, and inferred prefix offsets remain subject to the supplied budgets",
];
const NO_INDEPENDENT_HOLDOUT: &str = "No independent holdout run group was available; hypotheses remain discovery-only and unresolved on separate runs";

/// Evidence basis available for validating bootstrap hypotheses
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FramingValidationBasis {
    /// No independent run or complete session group was available for holdout
    DiscoveryOnly,
    /// At least one run group was held out from candidate generation
    HeldOutRuns,
}

/// Materialized boundary interpretations for one bootstrapped byte run
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FramingBootstrapRunReport {
    /// Per-hypothesis ranges, aliases, and any incomplete or invalid suffix
    pub boundaries: BoundaryExtractionReport,
    /// Candidate kinds omitted while this discovery run contributed hypotheses
    /// This is `None` for held-out runs, which do not contribute hypotheses
    pub candidate_generation_omissions: Option<usize>,
}

/// Framing hypotheses inferred from contiguous runs and checked across held-out runs
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FramingBootstrapReport {
    /// Deterministically ordered unique hypothesis preview retained from discovery runs
    pub hypotheses: Vec<FramingKind>,
    /// Materialized hypotheses applied to runs used for candidate generation
    pub discovery: Vec<FramingBootstrapRunReport>,
    /// Materialized hypotheses applied to runs kept out of candidate generation
    pub holdout: Vec<FramingBootstrapRunReport>,
    /// Run identifiers used to generate candidate hypotheses
    pub discovery_samples: Vec<u64>,
    /// Run identifiers held out from candidate generation
    pub holdout_samples: Vec<u64>,
    /// Basis used to separate discovery from holdout
    pub split_basis: HoldoutBasis,
    /// Whether independent held-out runs were available for checking hypotheses
    pub validation_basis: FramingValidationBasis,
    /// Candidate derivation slots omitted across discovery runs
    pub omitted_candidates: usize,
    /// Candidate hypotheses omitted from the retained hypothesis preview
    pub omitted_hypothesis_details: usize,
    /// Candidate boundary details omitted across materialized runs
    pub omitted_candidate_details: usize,
    /// Alias candidate references omitted across materialized runs
    pub omitted_alias_candidates: usize,
    /// Inclusive maximum offset searched for inferred length fields
    pub prefix_offset_limit: usize,
    /// Whether every candidate in the configured search plan was evaluated
    pub search_exhaustive_within_plan: bool,
    /// Whether all hypothesis, candidate, frame, and alias details were retained
    pub report_details_complete: bool,
    /// Limits on interpreting inferred ranges as a protocol grammar
    pub limitations: Vec<&'static str>,
}

/// Full framing hypotheses evaluated by one bootstrap analysis
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FramingBootstrapExecutionPlan {
    /// Deterministically ordered hypotheses materialized against every discovery and holdout run
    /// Search omissions are described by the paired report's `search_exhaustive_within_plan` field
    pub hypotheses: Vec<FramingKind>,
    /// Hypotheses that produced only complete boundaries on every available run
    /// This list is computed before bounded report details are retained
    pub surviving_hypotheses: Vec<FramingKind>,
}

/// In-memory execution plan paired with its bounded report
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FramingBootstrapExecution {
    /// Full typed plan used to evaluate the supplied runs
    pub execution_plan: FramingBootstrapExecutionPlan,
    /// Bounded evidence preview and explicit omission counts
    pub report: FramingBootstrapReport,
}

/// Infer framing candidates from contiguous runs and materialize them on discovery and holdout runs
///
/// Contextual inputs are split by complete source, scope, and session groups. Inputs
/// without context are split in supplied order. When no independent holdout group
/// exists, all runs remain in discovery and the report marks validation as unresolved
/// Each evaluated hypothesis is materialized on every available run
///
/// # Errors
/// Returns an error when input is empty or run identities, contexts, or selected budgets are invalid
pub fn bootstrap_framing_with_limits(
    runs: &[ByteRunSample<'_>],
    limits: ProtocolLimits,
) -> Result<FramingBootstrapReport, ProtocolError> {
    bootstrap_framing_with_execution_plan(runs, limits).map(|result| result.report)
}

/// Infer framing candidates and retain the complete evaluated plan beside its bounded report
///
/// The execution plan contains every unique hypothesis generated within the configured candidate
/// limit. Each plan hypothesis is applied to every available run, even when report budgets omit
/// hypothesis previews or candidate details. The paired report records search omissions so a
/// truncated search is not mistaken for an exhaustive one
///
/// # Errors
/// Returns an error when input is empty or run identities, contexts, or selected budgets are invalid
pub fn bootstrap_framing_with_execution_plan(
    runs: &[ByteRunSample<'_>],
    limits: ProtocolLimits,
) -> Result<FramingBootstrapExecution, ProtocolError> {
    let contextual = validate_runs(runs, limits)?;
    let samples = split_samples(runs)?;
    let (split, validation_basis) = split_runs(&samples, contextual)?;
    let plan = prepare_hypotheses(runs, &split.discovery, limits)?;
    let (mut survives, mut statuses) = evaluation_buffers(plan.hypotheses.len(), limits)?;
    let (discovery, holdout) = materialize_split_runs(
        runs,
        &split,
        &plan.hypotheses,
        plan.per_run_limits,
        &plan.discovery_omissions,
        &mut survives,
        &mut statuses,
    )?;
    let surviving_hypotheses = retained_survivors(&plan.hypotheses, &survives)?;

    let omitted_candidates = discovery
        .iter()
        .filter_map(|run| run.candidate_generation_omissions)
        .try_fold(0_usize, usize::checked_add)
        .ok_or(ProtocolError::InvalidLimits)?;
    let detail_summary = summarize_detail_omissions(&discovery, &holdout)?;
    let search_exhaustive_within_plan = omitted_candidates == 0;
    let report_details_complete = plan.omitted_hypothesis_details == 0 && detail_summary.complete;

    let additional_limitations =
        usize::from(validation_basis == FramingValidationBasis::DiscoveryOnly);
    let limitation_count = LIMITATIONS
        .len()
        .checked_add(additional_limitations)
        .ok_or(ProtocolError::InvalidLimits)?;
    let mut limitations = Vec::new();
    limitations
        .try_reserve_exact(limitation_count)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    limitations.extend_from_slice(&LIMITATIONS);
    if validation_basis == FramingValidationBasis::DiscoveryOnly {
        limitations.push(NO_INDEPENDENT_HOLDOUT);
    }

    Ok(FramingBootstrapExecution {
        execution_plan: FramingBootstrapExecutionPlan {
            hypotheses: plan.hypotheses,
            surviving_hypotheses,
        },
        report: FramingBootstrapReport {
            hypotheses: plan.report_hypotheses,
            discovery,
            holdout,
            discovery_samples: sample_ids(runs, &split.discovery)?,
            holdout_samples: sample_ids(runs, &split.holdout)?,
            split_basis: split.basis,
            validation_basis,
            omitted_candidates,
            omitted_hypothesis_details: plan.omitted_hypothesis_details,
            omitted_candidate_details: detail_summary.omitted_candidate_details,
            omitted_alias_candidates: detail_summary.omitted_alias_candidates,
            prefix_offset_limit: limits.max_prefix_offset,
            search_exhaustive_within_plan,
            report_details_complete,
            limitations,
        },
    })
}

struct DetailOmissionSummary {
    omitted_candidate_details: usize,
    omitted_alias_candidates: usize,
    complete: bool,
}

fn summarize_detail_omissions(
    discovery: &[FramingBootstrapRunReport],
    holdout: &[FramingBootstrapRunReport],
) -> Result<DetailOmissionSummary, ProtocolError> {
    let mut summary = DetailOmissionSummary {
        omitted_candidate_details: 0,
        omitted_alias_candidates: 0,
        complete: true,
    };
    for run in discovery.iter().chain(holdout) {
        summary.omitted_candidate_details = summary
            .omitted_candidate_details
            .checked_add(run.boundaries.omitted_candidate_details)
            .ok_or(ProtocolError::InvalidLimits)?;
        summary.omitted_alias_candidates = summary
            .omitted_alias_candidates
            .checked_add(run.boundaries.omitted_alias_candidates)
            .ok_or(ProtocolError::InvalidLimits)?;
        summary.complete &= run.boundaries.report_details_complete;
    }
    Ok(summary)
}

type RunEvaluationOutcome = Result<(BoundaryExtractionReport, Vec<BoundaryStatus>), ProtocolError>;

#[expect(
    clippy::too_many_lines,
    reason = "Coordinates parallel run evaluation and deterministic discovery-then-holdout folding"
)]
fn materialize_split_runs(
    runs: &[ByteRunSample<'_>],
    split: &SampleSplit,
    hypotheses: &[FramingKind],
    limits: ProtocolLimits,
    discovery_omissions: &[usize],
    survives: &mut [bool],
    statuses: &mut [BoundaryStatus],
) -> Result<
    (
        Vec<FramingBootstrapRunReport>,
        Vec<FramingBootstrapRunReport>,
    ),
    ProtocolError,
> {
    if survives.len() != hypotheses.len() || statuses.len() != hypotheses.len() {
        return Err(ProtocolError::InvalidLimits);
    }
    let total = split.discovery.len().saturating_add(split.holdout.len());
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(total);
    // Keep single-run cases and 1-CPU environments strictly inline with zero thread overhead
    if workers <= 1 {
        let discovery = materialize_runs(
            runs,
            &split.discovery,
            hypotheses,
            limits,
            Some(discovery_omissions),
            survives,
            statuses,
        )?;
        let holdout = materialize_runs(
            runs,
            &split.holdout,
            hypotheses,
            limits,
            None,
            survives,
            statuses,
        )?;
        return Ok((discovery, holdout));
    }

    // Build ordered work list: discovery runs first, then holdout runs
    let mut work = Vec::new();
    work.try_reserve_exact(total)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    work.extend_from_slice(&split.discovery);
    work.extend_from_slice(&split.holdout);

    let next_slot = AtomicUsize::new(0);
    let mut per_slot: Vec<Option<RunEvaluationOutcome>> = Vec::new();
    per_slot
        .try_reserve_exact(total)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    per_slot.resize_with(total, || None);

    let worker_results = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let work = &work;
            let next_slot = &next_slot;
            handles.push(scope.spawn(move || {
                let mut completed = Vec::new();
                loop {
                    let slot = next_slot.fetch_add(1, Ordering::Relaxed);
                    let Some(&run_index) = work.get(slot) else {
                        break;
                    };
                    let outcome = evaluate_one_run(runs, run_index, hypotheses, limits);
                    completed.push((slot, outcome));
                }
                completed
            }));
        }
        let mut all = Vec::with_capacity(workers);
        for handle in handles {
            match handle.join() {
                Ok(completed) => all.push(completed),
                Err(_) => return Err(ProtocolError::InvalidLimits),
            }
        }
        Ok(all)
    })?;

    for batch in worker_results {
        for (slot, outcome) in batch {
            if let Some(dest) = per_slot.get_mut(slot) {
                *dest = Some(outcome);
            }
        }
    }

    // Fold results in exact original discovery-then-holdout order so errors and outputs match
    let mut discovery = Vec::new();
    discovery
        .try_reserve_exact(split.discovery.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    let mut holdout = Vec::new();
    holdout
        .try_reserve_exact(split.holdout.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;

    let mut slot_iter = per_slot.into_iter();
    for &index in &split.discovery {
        let (boundaries, run_statuses) = slot_iter
            .next()
            .flatten()
            .ok_or(ProtocolError::InvalidLimits)??;
        for (survives, status) in survives.iter_mut().zip(run_statuses.iter()) {
            *survives &= *status == BoundaryStatus::Complete;
        }
        let candidate_generation_omissions = Some(
            discovery_omissions
                .get(index)
                .copied()
                .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?,
        );
        discovery.push(FramingBootstrapRunReport {
            boundaries,
            candidate_generation_omissions,
        });
    }
    for _ in &split.holdout {
        let (boundaries, run_statuses) = slot_iter
            .next()
            .flatten()
            .ok_or(ProtocolError::InvalidLimits)??;
        for (survives, status) in survives.iter_mut().zip(run_statuses.iter()) {
            *survives &= *status == BoundaryStatus::Complete;
        }
        holdout.push(FramingBootstrapRunReport {
            boundaries,
            candidate_generation_omissions: None,
        });
    }
    Ok((discovery, holdout))
}

fn evaluate_one_run(
    runs: &[ByteRunSample<'_>],
    run_index: usize,
    hypotheses: &[FramingKind],
    limits: ProtocolLimits,
) -> Result<(BoundaryExtractionReport, Vec<BoundaryStatus>), ProtocolError> {
    let run = runs
        .get(run_index)
        .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
    let mut statuses = Vec::new();
    statuses
        .try_reserve_exact(hypotheses.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    statuses.resize(hypotheses.len(), BoundaryStatus::InvalidCandidate);
    let boundaries =
        extract_boundaries_with_statuses(run, hypotheses, limits, Some(&mut statuses))?;
    Ok((boundaries, statuses))
}

fn materialize_runs(
    runs: &[ByteRunSample<'_>],
    indices: &[usize],
    hypotheses: &[FramingKind],
    limits: ProtocolLimits,
    omissions: Option<&[usize]>,
    survives: &mut [bool],
    statuses: &mut [BoundaryStatus],
) -> Result<Vec<FramingBootstrapRunReport>, ProtocolError> {
    if survives.len() != hypotheses.len() || statuses.len() != hypotheses.len() {
        return Err(ProtocolError::InvalidLimits);
    }
    let mut reports = Vec::new();
    reports
        .try_reserve_exact(indices.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    for index in indices {
        let run = runs
            .get(*index)
            .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
        let boundaries = extract_boundaries_with_statuses(run, hypotheses, limits, Some(statuses))?;
        for (survives, status) in survives.iter_mut().zip(statuses.iter()) {
            *survives &= *status == BoundaryStatus::Complete;
        }
        let candidate_generation_omissions = omissions
            .map(|values| {
                values
                    .get(*index)
                    .copied()
                    .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })
            })
            .transpose()?;
        reports.push(FramingBootstrapRunReport {
            boundaries,
            candidate_generation_omissions,
        });
    }
    Ok(reports)
}

fn evaluation_buffers(
    candidate_count: usize,
    limits: ProtocolLimits,
) -> Result<(Vec<bool>, Vec<BoundaryStatus>), ProtocolError> {
    if candidate_count > limits.max_candidates {
        return Err(ProtocolError::TooManyCandidates {
            count: candidate_count,
            maximum: limits.max_candidates,
        });
    }
    let mut survives = Vec::new();
    survives
        .try_reserve_exact(candidate_count)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    survives.resize(candidate_count, true);
    let mut statuses = Vec::new();
    statuses
        .try_reserve_exact(candidate_count)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    statuses.resize(candidate_count, BoundaryStatus::InvalidCandidate);
    Ok((survives, statuses))
}

fn retained_survivors(
    hypotheses: &[FramingKind],
    survives: &[bool],
) -> Result<Vec<FramingKind>, ProtocolError> {
    if hypotheses.len() != survives.len() {
        return Err(ProtocolError::InvalidLimits);
    }
    let survivor_count = survives
        .iter()
        .filter(|survives| **survives)
        .try_fold(0_usize, |count, _| {
            count.checked_add(1).ok_or(ProtocolError::InvalidLimits)
        })?;
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(survivor_count)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    retained.extend(
        hypotheses
            .iter()
            .zip(survives)
            .filter(|(_, survives)| **survives)
            .map(|(hypothesis, _)| hypothesis.clone()),
    );
    Ok(retained)
}

fn validate_runs(
    runs: &[ByteRunSample<'_>],
    limits: ProtocolLimits,
) -> Result<bool, ProtocolError> {
    validate_limits(limits)?;
    if runs.is_empty() {
        return Err(ProtocolError::InsufficientRuns { count: runs.len() });
    }
    if runs.len() > limits.max_samples {
        return Err(ProtocolError::TooManySamples {
            count: runs.len(),
            maximum: limits.max_samples,
        });
    }

    let contextual = runs.iter().any(|run| run.context.is_some());
    let mut identifiers = HashSet::new();
    identifiers
        .try_reserve(runs.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    let mut total_bytes = 0_usize;
    for run in runs {
        validate_run_fields(run, limits)?;
        if !identifiers.insert(run.sample) {
            return Err(ProtocolError::InvalidSampleId { sample: run.sample });
        }
        total_bytes =
            total_bytes
                .checked_add(run.bytes.len())
                .ok_or(ProtocolError::TotalBytesTooLarge {
                    total: usize::MAX,
                    maximum: limits.max_total_bytes,
                })?;
        if total_bytes > limits.max_total_bytes {
            return Err(ProtocolError::TotalBytesTooLarge {
                total: total_bytes,
                maximum: limits.max_total_bytes,
            });
        }

        if contextual && run.context.is_none() {
            return Err(ProtocolError::IncompleteContext { sample: run.sample });
        }
    }
    Ok(contextual)
}

fn split_runs(
    samples: &[MessageSample<'_>],
    contextual: bool,
) -> Result<(SampleSplit, FramingValidationBasis), ProtocolError> {
    if !contextual && samples.len() == 1 {
        return Ok((
            discovery_only_split(samples.len(), HoldoutBasis::SampleOrder)?,
            FramingValidationBasis::DiscoveryOnly,
        ));
    }

    match split_indices(samples, contextual) {
        Ok(split) => Ok((split, FramingValidationBasis::HeldOutRuns)),
        Err(ProtocolError::InsufficientSessionGroups { count }) if contextual && count == 1 => {
            Ok((
                discovery_only_split(samples.len(), HoldoutBasis::CompleteSessions)?,
                FramingValidationBasis::DiscoveryOnly,
            ))
        }
        Err(error) => Err(error),
    }
}

fn discovery_only_split(
    sample_count: usize,
    basis: HoldoutBasis,
) -> Result<SampleSplit, ProtocolError> {
    let mut discovery = Vec::new();
    discovery
        .try_reserve_exact(sample_count)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    discovery.extend(0..sample_count);
    Ok(SampleSplit {
        discovery,
        holdout: Vec::new(),
        basis,
    })
}

fn split_samples<'a>(runs: &[ByteRunSample<'a>]) -> Result<Vec<MessageSample<'a>>, ProtocolError> {
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(runs.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    for run in runs {
        samples.push(MessageSample {
            sample: run.sample,
            role: MessageRole::Unclassified,
            bytes: run.bytes,
            context: run.context.clone(),
        });
    }
    Ok(samples)
}

fn sample_ids(runs: &[ByteRunSample<'_>], indices: &[usize]) -> Result<Vec<u64>, ProtocolError> {
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(indices.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    for index in indices {
        let run = runs
            .get(*index)
            .ok_or(ProtocolError::InsufficientRuns { count: runs.len() })?;
        samples.push(run.sample);
    }
    Ok(samples)
}
