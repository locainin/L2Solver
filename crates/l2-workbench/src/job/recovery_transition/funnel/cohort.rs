//! Per-cohort input/hypothesis tracking, matching, stage projection, and merging

use super::super::{RecoveryCandidateSample, RecoveryTransitionOutcome, RecoveryTransitionStage};
use super::model::{
    AdmissionOmissions, CheckpointBaseline, Hypothesis, MAX_HYPOTHESES, MAX_RECOVERY_FUNNEL_INPUTS,
    MAX_SESSIONS, NoSurvivorReason, RecoveryFunnelAdmission, RecoveryFunnelAttribution,
    RecoveryFunnelEvent, RecoveryFunnelIdentity, RecoveryFunnelInput, RecoveryFunnelRegistration,
    StageView, insert_bounded, least_available, omitted_mask, outcome_mask, rejected_mask,
    surviving_mask,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::job::recovery_transition) struct Cohort {
    pub(super) identity: RecoveryFunnelIdentity,
    pub(super) sessions: Vec<u64>,
    pub(super) inputs: Vec<RecoveryFunnelInput>,
    pub(super) hypotheses: Vec<Hypothesis>,
    // Sorted deduplicated index of hypotheses' candidate_index values for O(log H) matching
    pub(super) candidate_indices: Vec<u64>,
    pub(super) input_limit_reached: bool,
    pub(super) hypothesis_limit_reached: bool,
    pub(super) admission_omissions: AdmissionOmissions,
    pub(super) checkpoint: Option<CheckpointBaseline>,
}

impl Cohort {
    pub(super) fn checkpoint_omissions(&self) -> (u64, u64) {
        let previous = self.checkpoint.as_ref();
        (
            previous
                .map_or(0, |item| item.omitted_input_links)
                .saturating_add(u64::try_from(self.inputs.len()).unwrap_or(u64::MAX)),
            previous
                .map_or(0, |item| item.omitted_hypotheses)
                .saturating_add(u64::try_from(self.hypotheses.len()).unwrap_or(u64::MAX)),
        )
    }

    pub(in crate::job::recovery_transition) const fn identity(&self) -> RecoveryFunnelIdentity {
        self.identity
    }

    pub(super) const fn new(identity: RecoveryFunnelIdentity) -> Self {
        Self {
            identity,
            sessions: Vec::new(),
            inputs: Vec::new(),
            hypotheses: Vec::new(),
            candidate_indices: Vec::new(),
            input_limit_reached: false,
            hypothesis_limit_reached: false,
            admission_omissions: AdmissionOmissions {
                resource_exhausted: false,
                cycle_skipped: false,
            },
            checkpoint: None,
        }
    }

    pub(super) fn register(&mut self, registration: &RecoveryFunnelRegistration<'_>) {
        if registration.total_inputs > registration.inputs.len()
            || registration.inputs.len() > MAX_RECOVERY_FUNNEL_INPUTS
        {
            self.input_limit_reached = true;
        }
        for input in registration.inputs.iter().take(MAX_RECOVERY_FUNNEL_INPUTS) {
            if !insert_bounded(&mut self.sessions, input.session_node_id, MAX_SESSIONS) {
                self.input_limit_reached = true;
                continue;
            }
            if !insert_bounded(&mut self.inputs, *input, MAX_RECOVERY_FUNNEL_INPUTS) {
                self.input_limit_reached = true;
            }
        }
        match registration.admission {
            RecoveryFunnelAdmission::Admitted(candidate) => self.record(
                RecoveryTransitionStage::Cohort,
                RecoveryTransitionOutcome::CohortAdmitted,
                *candidate,
                None,
            ),
            RecoveryFunnelAdmission::ResourceExhausted => {
                self.admission_omissions.resource_exhausted = true;
            }
            RecoveryFunnelAdmission::CycleSkipped => {
                self.admission_omissions.cycle_skipped = true;
            }
            RecoveryFunnelAdmission::Unknown => {}
        }
    }

    pub(super) fn record(
        &mut self,
        stage: RecoveryTransitionStage,
        outcome: RecoveryTransitionOutcome,
        sample: RecoveryCandidateSample,
        validated_artifact_sha256: Option<[u8; 32]>,
    ) {
        let mask = outcome_mask(outcome);
        let stage_start = self.hypotheses.partition_point(|item| item.stage < stage);
        if let Some(existing) = self
            .hypotheses
            .get_mut(stage_start..)
            .into_iter()
            .flatten()
            .take_while(|item| item.stage == stage)
            .find(|item| {
                item.input_batch_sha256 == sample.input_batch_sha256
                    && item.task_sha256 == sample.task_sha256
            })
        {
            existing.outcomes |= mask;
            existing.evidence_node_id =
                least_available(existing.evidence_node_id, sample.evidence_node_id);
            existing.validated_artifact_sha256 = least_available(
                existing.validated_artifact_sha256,
                validated_artifact_sha256,
            );
            return;
        }
        if self.hypotheses.len() >= MAX_HYPOTHESES {
            self.hypothesis_limit_reached = true;
            return;
        }
        let hypothesis = Hypothesis {
            stage,
            candidate_index: sample.candidate_index,
            input_batch_sha256: sample.input_batch_sha256,
            task_sha256: sample.task_sha256,
            input_blob_sha256: sample.input_blob_sha256,
            validated_artifact_sha256,
            outcomes: mask,
            evidence_node_id: sample.evidence_node_id,
        };
        let insert_at = self
            .hypotheses
            .binary_search(&hypothesis)
            .unwrap_or_else(|i| i);
        self.hypotheses.insert(insert_at, hypothesis);
        insert_bounded(
            &mut self.candidate_indices,
            sample.candidate_index,
            MAX_HYPOTHESES,
        );
    }

    pub(super) fn matches(&self, event: &RecoveryFunnelEvent<'_>) -> bool {
        (event.attribution == RecoveryFunnelAttribution::CandidateAndParents
            && (self
                .candidate_indices
                .binary_search(&event.candidate.candidate_index)
                .is_ok()
                || event
                    .parent_candidates
                    .iter()
                    .take(MAX_RECOVERY_FUNNEL_INPUTS)
                    .any(|parent| self.candidate_indices.binary_search(parent).is_ok())))
            || event
                .input_nodes
                .iter()
                .take(MAX_RECOVERY_FUNNEL_INPUTS)
                .any(|node| {
                    self.inputs
                        .binary_search_by_key(node, |input| input.node_id)
                        .is_ok()
                })
    }

    pub(super) fn stages(&self) -> Vec<StageView> {
        RecoveryTransitionStage::ALL
            .into_iter()
            .map(|stage| {
                let hypotheses = self.hypotheses.iter().filter(|item| item.stage == stage);
                let mut view = StageView {
                    stage,
                    observed_candidates: 0,
                    candidates_with_survivors: 0,
                    rejected_candidates: 0,
                    input_contradictions: 0,
                    omitted_candidates: 0,
                    unsupported_candidates: 0,
                    no_survivor_reasons: Vec::new(),
                    search_complete_within_plan: None,
                };
                let mut complete_reports = 0;
                for hypothesis in hypotheses {
                    view.observed_candidates += 1;
                    view.candidates_with_survivors +=
                        usize::from(hypothesis.outcomes & surviving_mask() != 0);
                    view.rejected_candidates +=
                        usize::from(hypothesis.outcomes & rejected_mask() != 0);
                    view.input_contradictions += usize::from(
                        hypothesis.outcomes
                            & outcome_mask(RecoveryTransitionOutcome::InputContradicted)
                            != 0,
                    );
                    view.omitted_candidates +=
                        usize::from(hypothesis.outcomes & omitted_mask() != 0);
                    view.unsupported_candidates += usize::from(
                        hypothesis.outcomes & outcome_mask(RecoveryTransitionOutcome::Unsupported)
                            != 0,
                    );
                    complete_reports += usize::from(
                        hypothesis.outcomes
                            & outcome_mask(RecoveryTransitionOutcome::SearchCompleteWithinPlan)
                            != 0,
                    );
                    view.add_no_survivor_reasons(hypothesis.outcomes);
                }
                if stage == RecoveryTransitionStage::Cohort {
                    // A retained source only establishes eligibility, not admission
                    let omitted = self.admission_omissions.count();
                    view.observed_candidates += omitted;
                    view.omitted_candidates += omitted;
                }
                if view.omitted_candidates > 0 || view.unsupported_candidates > 0 {
                    view.search_complete_within_plan = Some(false);
                } else if stage == RecoveryTransitionStage::Schema
                    && view.observed_candidates > 0
                    && complete_reports == view.observed_candidates
                    && !self.input_limit_reached
                    && !self.hypothesis_limit_reached
                {
                    // A diagnostic cap makes coverage unknown, not an omitted search
                    view.search_complete_within_plan = Some(true);
                }
                if let Some(previous) = self
                    .checkpoint
                    .as_ref()
                    .and_then(|checkpoint| checkpoint.stages.iter().find(|row| row.stage == stage))
                {
                    view.include_baseline(previous);
                }
                view
            })
            .collect()
    }

    pub(super) fn merge_from(&mut self, incoming: Self) {
        if let Some(incoming_checkpoint) = incoming.checkpoint {
            if let Some(existing) = &mut self.checkpoint {
                for (row, previous) in existing.stages.iter_mut().zip(&incoming_checkpoint.stages) {
                    row.include_baseline(previous);
                }
                existing.omitted_input_links = existing
                    .omitted_input_links
                    .saturating_add(incoming_checkpoint.omitted_input_links);
                existing.omitted_hypotheses = existing
                    .omitted_hypotheses
                    .saturating_add(incoming_checkpoint.omitted_hypotheses);
            } else {
                self.checkpoint = Some(incoming_checkpoint);
            }
        }
        self.input_limit_reached |= incoming.input_limit_reached;
        self.hypothesis_limit_reached |= incoming.hypothesis_limit_reached;
        self.admission_omissions.resource_exhausted |=
            incoming.admission_omissions.resource_exhausted;
        self.admission_omissions.cycle_skipped |= incoming.admission_omissions.cycle_skipped;
        for session in incoming.sessions {
            self.input_limit_reached |= !insert_bounded(&mut self.sessions, session, MAX_SESSIONS);
        }
        for input in incoming.inputs {
            if self.sessions.binary_search(&input.session_node_id).is_err() {
                self.input_limit_reached = true;
                continue;
            }
            self.input_limit_reached |=
                !insert_bounded(&mut self.inputs, input, MAX_RECOVERY_FUNNEL_INPUTS);
        }
        for item in incoming.hypotheses {
            if let Some(existing) = self.hypotheses.iter_mut().find(|existing| {
                existing.stage == item.stage
                    && existing.input_batch_sha256 == item.input_batch_sha256
                    && existing.task_sha256 == item.task_sha256
            }) {
                existing.outcomes |= item.outcomes;
                existing.validated_artifact_sha256 = least_available(
                    existing.validated_artifact_sha256,
                    item.validated_artifact_sha256,
                );
                existing.evidence_node_id =
                    least_available(existing.evidence_node_id, item.evidence_node_id);
            } else if self.hypotheses.len() < MAX_HYPOTHESES {
                let candidate_index = item.candidate_index;
                self.hypotheses.push(item);
                insert_bounded(&mut self.candidate_indices, candidate_index, MAX_HYPOTHESES);
            } else {
                self.hypothesis_limit_reached = true;
            }
        }
        self.hypotheses.sort_unstable();
    }
}

impl StageView {
    fn add_no_survivor_reasons(&mut self, outcomes: u32) {
        for (outcome, reason) in [
            (
                RecoveryTransitionOutcome::InsufficientTrainingMessages,
                NoSurvivorReason::InsufficientTrainingMessages,
            ),
            (
                RecoveryTransitionOutcome::NoStructuralCandidateSpace,
                NoSurvivorReason::NoStructuralCandidateSpace,
            ),
            (
                RecoveryTransitionOutcome::NoSchemaSurvivedStrictParsing,
                NoSurvivorReason::NoSchemaSurvivedStrictParsing,
            ),
        ] {
            if outcomes & outcome_mask(outcome) != 0 && !self.no_survivor_reasons.contains(&reason)
            {
                self.no_survivor_reasons.push(reason);
            }
        }
    }

    fn include_baseline(&mut self, previous: &Self) {
        let new_observations = self.observed_candidates;
        // The resumed and saved candidates may overlap, so the maximum is a lower bound
        self.observed_candidates = self.observed_candidates.max(previous.observed_candidates);
        self.candidates_with_survivors = self
            .candidates_with_survivors
            .max(previous.candidates_with_survivors);
        self.rejected_candidates = self.rejected_candidates.max(previous.rejected_candidates);
        self.input_contradictions = self.input_contradictions.max(previous.input_contradictions);
        self.omitted_candidates = self.omitted_candidates.max(previous.omitted_candidates);
        self.unsupported_candidates = self
            .unsupported_candidates
            .max(previous.unsupported_candidates);
        for reason in &previous.no_survivor_reasons {
            if !self.no_survivor_reasons.contains(reason) {
                self.no_survivor_reasons.push(*reason);
            }
        }
        self.search_complete_within_plan = match (
            previous.search_complete_within_plan,
            self.search_complete_within_plan,
        ) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (prior, _) if new_observations == 0 => prior,
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
    }
}

pub(super) fn unique_candidate_indices(hypotheses: &[Hypothesis]) -> Vec<u64> {
    let mut indices: Vec<u64> = hypotheses.iter().map(|item| item.candidate_index).collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}
