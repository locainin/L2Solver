//! Funnel container state, freeze/thaw snapshot sharing, event attribution, and merging

use super::super::{
    RecoveryCandidateSample, RecoveryPublicationSample, RecoveryTransitionOutcome,
    RecoveryTransitionStage,
};
use super::{
    cohort::Cohort,
    model::{
        CheckpointBaseline, FunnelOmissionReason, FunnelOmissionReasons, MAX_COHORTS,
        MAX_RECOVERY_FUNNEL_INPUTS, RecoveryFunnelEvent, RecoveryFunnelIdentity,
        RecoveryFunnelRegistration, outcome_mask,
    },
    serde::{CheckpointFunnel, FunnelView},
};
use crate::job::MemoryLease;
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub(in crate::job::recovery_transition) struct Funnel {
    pub(super) cohorts: Vec<Cohort>,
    // Snapshot copies share immutable cohorts and the charge for their entire lifetime
    frozen: Option<Arc<FrozenCohorts>>,
    pub(super) omission_reasons: FunnelOmissionReasons,
}

#[derive(Debug)]
struct FrozenCohorts {
    cohorts: Vec<Cohort>,
    // Fields are dropped in declaration order, so data is released before its charge
    _memory: Option<MemoryLease>,
}

impl PartialEq for Funnel {
    fn eq(&self, other: &Self) -> bool {
        self.cohorts() == other.cohorts() && self.omission_reasons == other.omission_reasons
    }
}

impl Eq for Funnel {}

impl Funnel {
    pub(in crate::job::recovery_transition) const fn view(
        &self,
        publication_incomplete: bool,
    ) -> FunnelView<'_> {
        FunnelView::new(self, publication_incomplete)
    }

    pub(in crate::job::recovery_transition) fn validation_identities_unavailable(
        &self,
        compact: bool,
    ) -> bool {
        self.omission_reasons.total() > 0
            || self.cohorts().iter().any(|cohort| {
                cohort.input_limit_reached
                    || cohort.hypothesis_limit_reached
                    || cohort.hypotheses.iter().any(|item| {
                        item.stage == RecoveryTransitionStage::Validation
                            && item.outcomes & outcome_mask(RecoveryTransitionOutcome::Validated)
                                != 0
                            && (compact || item.validated_artifact_sha256.is_none())
                    })
                    || cohort.checkpoint.as_ref().is_some_and(|checkpoint| {
                        checkpoint.omitted_hypotheses > 0
                            && checkpoint.stages.iter().any(|stage| {
                                stage.stage == RecoveryTransitionStage::Validation
                                    && stage.candidates_with_survivors > 0
                            })
                    })
            })
    }

    pub(in crate::job::recovery_transition) const fn checkpoint_view(
        &self,
        include_cohorts: bool,
    ) -> CheckpointFunnel<'_> {
        CheckpointFunnel::new(self, include_cohorts)
    }

    pub(in crate::job::recovery_transition) fn has_checkpoint_projection(&self) -> bool {
        self.omission_reasons.checkpoint_size > 0
            || self
                .cohorts()
                .iter()
                .any(|cohort| cohort.checkpoint.is_some())
    }

    pub(in crate::job::recovery_transition) fn compact_checkpoint(&mut self) {
        self.thaw(MAX_COHORTS, MAX_COHORTS);
        for cohort in &mut self.cohorts {
            let stages = cohort.stages();
            let (omitted_input_links, omitted_hypotheses) = cohort.checkpoint_omissions();
            cohort.input_limit_reached |= omitted_input_links > 0;
            cohort.hypothesis_limit_reached |= omitted_hypotheses > 0;
            cohort.inputs = Vec::new();
            cohort.hypotheses = Vec::new();
            cohort.candidate_indices = Vec::new();
            cohort.checkpoint = Some(CheckpointBaseline {
                stages,
                omitted_input_links,
                omitted_hypotheses,
            });
        }
    }

    pub(in crate::job::recovery_transition) fn omit_cohorts(
        &mut self,
        reason: FunnelOmissionReason,
    ) {
        let count = u64::try_from(self.cohorts().len()).unwrap_or(u64::MAX);
        self.cohorts = Vec::new();
        self.frozen = None;
        self.omit(reason, count);
    }

    pub(in crate::job::recovery_transition) fn progress_copy(&self) -> Self {
        // Suppression affects only this observation. Retain the original reasons
        // separately from the number of rows withheld from the progress stream
        let mut view = Self::from_checkpoint(Vec::new(), self.omission_reasons);
        view.omit(
            FunnelOmissionReason::ProgressView,
            u64::try_from(self.cohorts().len()).unwrap_or(u64::MAX),
        );
        view
    }

    pub(in crate::job::recovery_transition) fn cohorts(&self) -> &[Cohort] {
        self.frozen
            .as_ref()
            .map_or(self.cohorts.as_slice(), |frozen| frozen.cohorts.as_slice())
    }

    pub(in crate::job::recovery_transition) const fn from_checkpoint(
        cohorts: Vec<Cohort>,
        omission_reasons: FunnelOmissionReasons,
    ) -> Self {
        Self {
            cohorts,
            frozen: None,
            omission_reasons,
        }
    }

    pub(in crate::job::recovery_transition) fn snapshot_copy(
        &self,
        cohort_limit: usize,
        memory_limit: usize,
    ) -> Self {
        let source = self.cohorts();
        let within_cohort_limit = source.len().min(cohort_limit);
        let retained = within_cohort_limit.min(memory_limit);
        let mut copy = Self {
            cohorts: source.iter().take(retained).cloned().collect(),
            frozen: None,
            omission_reasons: self.omission_reasons,
        };
        copy.omit(
            FunnelOmissionReason::CohortLimit,
            u64::try_from(source.len() - within_cohort_limit).unwrap_or(u64::MAX),
        );
        copy.omit(
            FunnelOmissionReason::MemoryAdmission,
            u64::try_from(within_cohort_limit - retained).unwrap_or(u64::MAX),
        );
        copy
    }

    pub(in crate::job::recovery_transition) fn freeze(&mut self, memory: Option<MemoryLease>) {
        if self.cohorts.is_empty() {
            return;
        }
        let cohorts = std::mem::take(&mut self.cohorts);
        self.frozen = Some(Arc::new(FrozenCohorts {
            cohorts,
            _memory: memory,
        }));
    }

    pub(in crate::job::recovery_transition) fn thaw(
        &mut self,
        cohort_limit: usize,
        memory_limit: usize,
    ) {
        let count = self.cohorts().len();
        let within_cohort_limit = count.min(cohort_limit);
        let retained = within_cohort_limit.min(memory_limit);
        if let Some(frozen) = self.frozen.take() {
            self.cohorts = match Arc::try_unwrap(frozen) {
                Ok(mut owned) => {
                    if retained < count {
                        owned.cohorts.truncate(retained);
                        owned.cohorts.shrink_to_fit();
                    }
                    std::mem::take(&mut owned.cohorts)
                }
                Err(shared) => shared.cohorts.iter().take(retained).cloned().collect(),
            };
        } else if retained < count {
            self.cohorts.truncate(retained);
            self.cohorts.shrink_to_fit();
        }
        self.omit(
            FunnelOmissionReason::CohortLimit,
            u64::try_from(count - within_cohort_limit).unwrap_or(u64::MAX),
        );
        self.omit(
            FunnelOmissionReason::MemoryAdmission,
            u64::try_from(within_cohort_limit - retained).unwrap_or(u64::MAX),
        );
    }

    pub(in crate::job::recovery_transition) fn contains(
        &self,
        identity: RecoveryFunnelIdentity,
    ) -> bool {
        self.cohorts()
            .binary_search_by_key(&identity, |cohort| cohort.identity)
            .is_ok()
    }

    pub(in crate::job::recovery_transition) const fn omit(
        &mut self,
        reason: FunnelOmissionReason,
        amount: u64,
    ) {
        self.omission_reasons.add(reason, amount);
    }

    pub(in crate::job::recovery_transition) fn register(
        &mut self,
        registration: RecoveryFunnelRegistration<'_>,
    ) {
        let index = self
            .cohorts
            .binary_search_by_key(&registration.identity, |cohort| cohort.identity);
        let index = match index {
            Ok(index) => index,
            Err(index) if self.cohorts.len() < MAX_COHORTS => {
                self.cohorts
                    .insert(index, Cohort::new(registration.identity));
                index
            }
            Err(_) => {
                self.omit(FunnelOmissionReason::CohortLimit, 1);
                return;
            }
        };
        if let Some(cohort) = self.cohorts.get_mut(index) {
            cohort.register(&registration);
        }
    }

    pub(in crate::job::recovery_transition) fn record(&mut self, event: RecoveryFunnelEvent<'_>) {
        let mut matched = false;
        for cohort in &mut self.cohorts {
            if cohort.matches(&event) {
                matched = true;
                cohort.record(
                    event.stage,
                    event.outcome,
                    *event.candidate,
                    event.validated_artifact_sha256,
                );
            }
        }
        if !matched
            || !event.attribution_complete
            || event.input_nodes.len() > MAX_RECOVERY_FUNNEL_INPUTS
            || event.parent_candidates.len() > MAX_RECOVERY_FUNNEL_INPUTS
        {
            let reason = if event.attribution_complete
                && event.input_nodes.len() <= MAX_RECOVERY_FUNNEL_INPUTS
                && event.parent_candidates.len() <= MAX_RECOVERY_FUNNEL_INPUTS
            {
                FunnelOmissionReason::UnattributedCandidate
            } else {
                FunnelOmissionReason::AssociationLimit
            };
            self.omit(reason, 1);
        }
    }

    pub(in crate::job::recovery_transition) fn record_for_cohort(
        &mut self,
        identity: RecoveryFunnelIdentity,
        stage: RecoveryTransitionStage,
        outcome: RecoveryTransitionOutcome,
        sample: RecoveryCandidateSample,
    ) {
        if let Ok(index) = self
            .cohorts
            .binary_search_by_key(&identity, |cohort| cohort.identity)
            && let Some(cohort) = self.cohorts.get_mut(index)
        {
            cohort.record(stage, outcome, sample, None);
        } else {
            self.omit(FunnelOmissionReason::UnattributedCandidate, 1);
        }
    }

    pub(in crate::job::recovery_transition) fn record_publication(
        &mut self,
        outcome: RecoveryTransitionOutcome,
        publication: RecoveryPublicationSample,
    ) {
        if publication.artifact_count == Some(0) {
            // A sample cannot identify an artifact in a declared empty set
            return;
        }
        let Some(artifact) = publication.artifact else {
            return;
        };
        for cohort in &mut self.cohorts {
            // Publication samples identify one exact artifact, not every output in the set
            let validated = cohort
                .hypotheses
                .iter()
                .filter(|item| {
                    item.stage == RecoveryTransitionStage::Validation
                        && item.outcomes & outcome_mask(RecoveryTransitionOutcome::Validated) != 0
                        && item.validated_artifact_sha256 == Some(artifact.sha256)
                })
                .cloned()
                .collect::<Vec<_>>();
            for item in validated {
                cohort.record(
                    RecoveryTransitionStage::Publication,
                    outcome,
                    RecoveryCandidateSample {
                        candidate_index: item.candidate_index,
                        input_node_id: 0,
                        input_blob_sha256: item.input_blob_sha256,
                        input_batch_sha256: item.input_batch_sha256,
                        task_sha256: item.task_sha256,
                        source_range: None,
                        input_count: 0,
                        evidence_node_id: item.evidence_node_id,
                    },
                    None,
                );
            }
        }
    }

    pub(in crate::job::recovery_transition) fn merge(&mut self, other: Self) {
        self.thaw(MAX_COHORTS, MAX_COHORTS);
        let mut other = other;
        other.thaw(MAX_COHORTS, MAX_COHORTS);
        self.omission_reasons.merge(other.omission_reasons);
        for incoming in other.cohorts {
            match self
                .cohorts
                .binary_search_by_key(&incoming.identity, |cohort| cohort.identity)
            {
                Ok(index) => {
                    if let Some(current) = self.cohorts.get_mut(index) {
                        current.merge_from(incoming);
                    }
                }
                Err(index) if self.cohorts.len() < MAX_COHORTS => {
                    self.cohorts.insert(index, incoming);
                }
                Err(_) => self.omit(FunnelOmissionReason::CohortLimit, 1),
            }
        }
    }
}
