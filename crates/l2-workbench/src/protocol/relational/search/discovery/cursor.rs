//! Candidate-boundary continuation for across-session relational searches

use super::{
    CandidateId, CandidateOutcome, CandidateParameters, INITIAL_RANK_ORDERED_PAIR_WINDOW,
    LocatorCandidate, LocatorPair, LocatorPairSchedule, PairStreamRow, PayloadFamilyIndex,
    PayloadHeaderGroup, PayloadRankGroup, PreparedSearch, RankedLocatorFamily, RankedPairEntry,
    RankedPayloadLocator, RelationalAppliedOutput, RelationalCandidateEvaluation,
    RelationalCandidateEvaluationReport, RelationalCandidateOutputs, RelationalEvaluationError,
    RelationalFit, RelationalFitStatus, RelationalOperationTemplate, RelationalRecordSample,
    RelationalReplayHistory, RelationalSessionId, RelationalTransformCandidate,
    RelationalTransformError, RelationalTransformEvaluationContext,
    RelationalTransformEvaluationOptions, RelationalTransformPlan, RelationalTransformRule,
    RelationalTransformStatus, RetainedCandidate, RetentionMode, SearchContext, SearchSettings,
    SearchState, SeedHeaderGroup, SeedRankGroup, SessionGroup, build_report, candidate_parameters,
    candidate_status, locator_pair_overlaps, prepare_search, validate_plan,
};
use crate::{job::Job, serialization::Sha256Writer};
use std::{collections::BTreeSet, error::Error, fmt};

#[cfg(test)]
#[path = "../../../../../tests/protocol/relational/search/cursor/scheduler.rs"]
mod scheduler_tests;

// Change this version when the saved format or continuation semantics change
const CURSOR_VERSION: u32 = 3;

mod budget;
mod output;
mod partition;
mod position;
mod preparation;
pub use budget::RelationalRestoreBudget;
pub use partition::{
    prepare_relational_session_partition, validate_relational_producer_parameters,
};
#[cfg(test)]
use position::SavedSchedule;
use position::{PairPosition, PairStage, Position};
pub(super) use position::{ParameterAction, ParameterPosition};

/// A saved search boundary, including retained candidate evidence and caller assessments
///
/// The associated history and job work snapshot must be restored from the same committed
/// generation. The first boundary follows the initial candidate and prefix-ranking stages.
pub struct RelationalSearchCursor<T> {
    identity: [u8; 32],
    session_id: u64,
    search: SearchState<T>,
    prepared: PreparedSearch,
    schedule: Option<LocatorPairSchedule>,
    initial_pairs: Vec<(usize, usize)>,
    pre_evaluated: BTreeSet<CandidateId>,
    position: Position,
}

impl<T> fmt::Debug for RelationalSearchCursor<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelationalSearchCursor")
            .field("candidates_examined", &self.search.candidates_examined)
            .finish_non_exhaustive()
    }
}

impl<T> RelationalSearchCursor<T> {
    /// Number of complete candidate attempts charged before this boundary
    #[must_use]
    pub const fn candidates_examined(&self) -> usize {
        self.search.candidates_examined
    }

    /// Borrow all currently retained assessments in checkpoint candidate order
    ///
    /// Assessments for evicted or never-retained candidates are not included
    pub fn assessments(&self) -> impl Iterator<Item = &T> {
        self.search
            .candidates
            .iter()
            .map(|candidate| &candidate.assessment)
    }

    /// Borrow the frozen discovery and held-out complete-session partition
    #[must_use]
    pub fn session_partition(&self) -> (&[RelationalSessionId], &[RelationalSessionId]) {
        (
            &self.prepared.discovery_sessions,
            &self.prepared.heldout_sessions,
        )
    }
}

/// Search completion or a boundary that can be committed and resumed
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "avoid a fallible heap allocation at each candidate boundary"
)]
pub enum RelationalSearchStep<T> {
    /// No further work is scheduled under this plan
    Complete(RelationalCandidateEvaluationReport<T>),
    /// More work remains and no candidate is partially committed
    Paused(RelationalSearchCursor<T>),
}

/// A rejected cursor or caller-owned assessment conversion failure
#[derive(Debug)]
pub enum RelationalCursorError<E> {
    /// The stored representation is corrupt or unsupported
    InvalidCheckpoint,
    /// The encoded checkpoint exceeds the caller's byte ceiling
    CheckpointTooLarge,
    /// The caller's separate checkpoint validation work allowance was exhausted
    RestoreWorkLimit,
    /// Aggregate metadata admission rejected the decoded checkpoint
    Memory(crate::job::JsonMemoryError),
    /// Preparing the restored search failed or was cancelled
    Search(RelationalTransformError),
    /// Bounded storage could not be reserved
    AllocationFailed,
    /// The caller rejected an assessment during conversion
    Assessment(E),
}

impl<E: fmt::Display> fmt::Display for RelationalCursorError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCheckpoint => f.write_str("invalid relational search checkpoint"),
            Self::CheckpointTooLarge => {
                f.write_str("relational search checkpoint exceeds its byte limit")
            }
            Self::RestoreWorkLimit => {
                f.write_str("relational checkpoint validation work limit exceeded")
            }
            Self::Memory(error) => write!(f, "relational checkpoint memory: {error}"),
            Self::Search(error) => write!(f, "relational checkpoint search: {error}"),
            Self::AllocationFailed => f.write_str("relational search checkpoint allocation failed"),
            Self::Assessment(error) => write!(f, "relational assessment checkpoint: {error}"),
        }
    }
}
impl<E: Error + 'static> Error for RelationalCursorError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Assessment(error) => Some(error),
            Self::Memory(error) => Some(error),
            Self::Search(error) => Some(error),
            _ => None,
        }
    }
}

const fn invalid_cursor() -> RelationalTransformError {
    RelationalTransformError::InvalidInput("invalid or incompatible relational search cursor")
}

fn identity(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    options: RelationalTransformEvaluationOptions,
    job: Option<&Job>,
) -> Result<[u8; 32], RelationalTransformError> {
    let mut writer = Sha256Writer::new();
    writer.update(b"l2-relational-search-cursor-v1");
    serde_json::to_writer(&mut writer, plan).map_err(|_| invalid_cursor())?;
    writer.update(options.max_retained_output_bytes.to_le_bytes());
    writer.update(samples.len().to_le_bytes());
    for sample in samples {
        writer.update(sample.sample.to_le_bytes());
        writer.update(sample.session_order.to_le_bytes());
        writer.update(sample.context.session.to_le_bytes());
        writer.update([match sample.context.direction {
            crate::protocol::Direction::FirstToSecond => 0,
            crate::protocol::Direction::SecondToFirst => 1,
        }]);
        for bytes in [
            sample.context.source.as_bytes(),
            sample.context.scope.as_bytes(),
            sample.bytes,
        ] {
            writer.update(bytes.len().to_le_bytes());
            // Check between bounded chunks while hashing large immutable cohorts
            for chunk in bytes.chunks(64 * 1024) {
                if let Some(job) = job {
                    job.check_cancelled()?;
                }
                writer.update(chunk);
            }
        }
    }
    Ok(writer.finalize())
}

mod checkpoint;
pub(super) use checkpoint::deserialize_candidate;
mod output_codec;
pub(super) use output_codec::deserialize_outputs;

fn history_identity(
    history: Option<&RelationalReplayHistory>,
    job: Option<&Job>,
) -> Result<Option<[u8; 32]>, RelationalTransformError> {
    history
        .map(|history| history.checkpoint_identity(job))
        .transpose()
}

mod session;
mod validation;
pub use session::RelationalSearchSession;
use validation::restoration_scratch_bytes;
use validation::validate_cursor;

#[derive(Clone, Copy)]
struct StepBounds {
    candidate_end: usize,
    traversal: usize,
}

#[expect(
    clippy::too_many_lines,
    reason = "keep the candidate boundary and phase transitions together"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "advance the scheduler and search under one candidate boundary"
)]
fn drive<T, E, F>(
    context: &SearchContext<'_, '_>,
    search: &mut SearchState<T>,
    mut history: Option<&mut RelationalReplayHistory>,
    initial: &[(usize, usize)],
    pre_evaluated: &BTreeSet<CandidateId>,
    position: &mut Position,
    schedule: &mut Option<LocatorPairSchedule>,
    bounds: StepBounds,
    evaluator: &mut F,
) -> Result<bool, RelationalEvaluationError<E>>
where
    F: FnMut(
        &RelationalTransformEvaluationContext<'_>,
        &RelationalTransformCandidate,
        &[RelationalAppliedOutput],
        &[RelationalAppliedOutput],
    ) -> Result<RelationalCandidateEvaluation<T>, E>,
{
    match (&position.stage, schedule.as_ref()) {
        (PairStage::Absolute { schedule: None }, Some(_))
        | (PairStage::Initial { .. } | PairStage::Anchored { .. }, None) => {}
        _ => return Err(invalid_cursor().into()),
    }
    let mut traversed = 0_usize;
    loop {
        check_traversal_cancellation(context.job, traversed)?;
        // Cached rejections and skipped pairs still consume bounded traversal time
        if search.candidates_examined >= bounds.candidate_end || traversed >= bounds.traversal {
            return Ok(false);
        }
        if position.current.is_none() {
            let pair = match &mut position.stage {
                PairStage::Initial { next } => {
                    if let Some(&pair) = initial.get(*next) {
                        *next += 1;
                        traversed += 1;
                        Some(pair)
                    } else {
                        position.stage = PairStage::Absolute { schedule: None };
                        *schedule = Some(LocatorPairSchedule::new(
                            &context.prepared.seed_locators,
                            &context.prepared.payload_locators,
                        )?);
                        continue;
                    }
                }
                PairStage::Absolute { .. } => {
                    let next = loop {
                        check_traversal_cancellation(context.job, traversed)?;
                        if traversed >= bounds.traversal {
                            return Ok(false);
                        }
                        let Some(pair) = schedule.as_mut().ok_or(invalid_cursor())?.next() else {
                            break None;
                        };
                        traversed += 1;
                        if initial.contains(&pair) {
                            continue;
                        }
                        let Some(locators) = context.locator_pair(pair.0, pair.1) else {
                            continue;
                        };
                        if !locator_pair_overlaps(
                            context.samples,
                            &context.prepared.discovery_indexes,
                            locators,
                        ) {
                            break Some(pair);
                        }
                    };
                    if next.is_none() {
                        position.stage = PairStage::Anchored { next: 0 };
                        *schedule = None;
                        continue;
                    }
                    next
                }
                PairStage::Anchored { next } => {
                    let mut pair = None;
                    while let Some(payload) = context.prepared.payload_locators.get(*next) {
                        check_traversal_cancellation(context.job, traversed)?;
                        if traversed >= bounds.traversal {
                            return Ok(false);
                        }
                        traversed += 1;
                        let index = *next;
                        *next += 1;
                        if let Some(seed) = payload.anchor_seed_index {
                            pair = Some((seed, index));
                            break;
                        }
                    }
                    if pair.is_none() {
                        return Ok(true);
                    }
                    pair
                }
            };
            if let Some((seed, payload)) = pair {
                position.current = Some(PairPosition {
                    seed,
                    payload,
                    parameters: ParameterPosition::default(),
                });
            }
        }
        let current = position.current.as_mut().ok_or(invalid_cursor())?;
        if traversed >= bounds.traversal {
            return Ok(false);
        }
        let action = current.parameters.next(context.plan)?;
        traversed += 1;
        match action {
            None => position.current = None,
            Some(ParameterAction::Alias) => context.count_equivalent_candidate_aliases(search)?,
            Some(ParameterAction::Candidate(index, parameters)) => {
                let id = CandidateId {
                    seed: current.seed,
                    payload: current.payload,
                    parameter: index,
                };
                if pre_evaluated.contains(&id) {
                    continue;
                }
                let pair = context
                    .locator_pair(current.seed, current.payload)
                    .ok_or(invalid_cursor())?;
                if context.try_candidate(
                    search,
                    history.as_deref_mut(),
                    pair.seed_locator,
                    pair.payload_locator,
                    parameters,
                    evaluator,
                )? != CandidateOutcome::Continue
                {
                    return Ok(true);
                }
            }
        }
    }
}

fn check_traversal_cancellation(
    job: Option<&Job>,
    traversed: usize,
) -> Result<(), RelationalTransformError> {
    if traversed.is_multiple_of(256)
        && let Some(job) = job
    {
        job.check_cancelled()?;
    }
    Ok(())
}
