//! Wire serialization, compact checkpoint projection, and bounded deserialization for the funnel

use super::super::{RecoveryTransitionOutcome, RecoveryTransitionStage, digest};
use super::{
    cohort::{Cohort, unique_candidate_indices},
    model::{
        AdmissionOmissions, CheckpointBaseline, FunnelOmissionReason, Hypothesis, MAX_COHORTS,
        MAX_HYPOTHESES, MAX_RECOVERY_FUNNEL_INPUTS, MAX_SESSIONS, NoSurvivorReason,
        RecoveryFunnelIdentity, RecoveryFunnelInput, StageView, strictly_ordered,
    },
    state::Funnel,
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer, de,
    ser::{SerializeSeq, SerializeStruct},
};

#[derive(Serialize)]
struct StageTotals {
    stage: RecoveryTransitionStage,
    observed_cohorts: usize,
    cohorts_with_survivors: usize,
    cohorts_with_rejections: usize,
    cohorts_with_input_contradictions: usize,
    cohorts_with_omissions: usize,
    cohorts_with_unsupported: usize,
    candidate_cohort_pairs_with_survivors: usize,
    counts_are_lower_bounds: bool,
}

pub(in crate::job::recovery_transition) struct FunnelView<'a> {
    funnel: &'a Funnel,
    publication_incomplete: bool,
}

impl<'a> FunnelView<'a> {
    pub(super) const fn new(funnel: &'a Funnel, publication_incomplete: bool) -> Self {
        Self {
            funnel,
            publication_incomplete,
        }
    }
}

impl Serialize for FunnelView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let funnel = self.funnel;
        let cohorts = funnel.cohorts();
        let omitted_events = funnel.omission_reasons.total();
        // Empty jobs retain their previous compact checkpoint size
        if cohorts.is_empty() && omitted_events == 0 {
            return serializer.serialize_struct("Funnel", 0)?.end();
        }
        if cohorts.is_empty() {
            let mut state = serializer.serialize_struct("Funnel", 2)?;
            state.serialize_field("funnel_omitted_events", &omitted_events)?;
            state.serialize_field("funnel_omission_reasons", &funnel.omission_reasons)?;
            return state.end();
        }
        let lower_bounds = omitted_events != 0
            || cohorts.iter().any(|cohort| {
                cohort.input_limit_reached
                    || cohort.hypothesis_limit_reached
                    || !cohort.admission_omissions.is_empty()
                    || cohort.checkpoint.is_some()
            });
        let mut totals = RecoveryTransitionStage::ALL
            .into_iter()
            .map(|stage| StageTotals {
                stage,
                observed_cohorts: 0,
                cohorts_with_survivors: 0,
                cohorts_with_rejections: 0,
                cohorts_with_input_contradictions: 0,
                cohorts_with_omissions: 0,
                cohorts_with_unsupported: 0,
                candidate_cohort_pairs_with_survivors: 0,
                counts_are_lower_bounds: lower_bounds
                    || (stage == RecoveryTransitionStage::Publication
                        && self.publication_incomplete),
            })
            .collect::<Vec<_>>();
        let cohort_stages: Vec<Vec<StageView>> = cohorts.iter().map(Cohort::stages).collect();
        for stages in &cohort_stages {
            for (total, stage) in totals.iter_mut().zip(stages) {
                total.observed_cohorts += usize::from(stage.observed_candidates > 0);
                total.cohorts_with_survivors += usize::from(stage.candidates_with_survivors > 0);
                total.cohorts_with_rejections += usize::from(stage.rejected_candidates > 0);
                total.cohorts_with_input_contradictions +=
                    usize::from(stage.input_contradictions > 0);
                total.cohorts_with_omissions += usize::from(stage.omitted_candidates > 0);
                total.cohorts_with_unsupported += usize::from(stage.unsupported_candidates > 0);
                total.candidate_cohort_pairs_with_survivors += stage.candidates_with_survivors;
            }
        }
        let mut state = serializer.serialize_struct("Funnel", 4)?;
        state.serialize_field("cohorts", &SerializedCohorts(cohorts, &cohort_stages))?;
        state.serialize_field("funnel_omitted_events", &omitted_events)?;
        state.serialize_field("funnel_omission_reasons", &funnel.omission_reasons)?;
        state.serialize_field("funnel_stages", &totals)?;
        state.end()
    }
}

struct SerializedCohorts<'a>(&'a [Cohort], &'a [Vec<StageView>]);

impl Serialize for SerializedCohorts<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for (cohort, stages) in self.0.iter().zip(self.1) {
            sequence.serialize_element(&SerializedCohort(cohort, stages))?;
        }
        sequence.end()
    }
}

struct SerializedCohort<'a>(&'a Cohort, &'a [StageView]);

impl Serialize for SerializedCohort<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_cohort_with_stages(self.0, self.1, serializer, false)
    }
}

pub(in crate::job::recovery_transition) struct CheckpointFunnel<'a> {
    funnel: &'a Funnel,
    include_cohorts: bool,
}

impl<'a> CheckpointFunnel<'a> {
    pub(super) const fn new(funnel: &'a Funnel, include_cohorts: bool) -> Self {
        Self {
            funnel,
            include_cohorts,
        }
    }
}

impl Serialize for CheckpointFunnel<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let cohorts = self.funnel.cohorts();
        let mut reasons = self.funnel.omission_reasons;
        if !self.include_cohorts {
            reasons.add(
                FunnelOmissionReason::CheckpointSize,
                u64::try_from(cohorts.len()).unwrap_or(u64::MAX),
            );
        }
        let count = usize::from(self.include_cohorts && !cohorts.is_empty());
        let mut state = serializer.serialize_struct("Funnel", count + 2)?;
        if count > 0 {
            state.serialize_field("cohorts", &CheckpointCohorts(cohorts))?;
        }
        state.serialize_field("funnel_omitted_events", &reasons.total())?;
        state.serialize_field("funnel_omission_reasons", &reasons)?;
        state.end()
    }
}

struct CheckpointCohorts<'a>(&'a [Cohort]);

impl Serialize for CheckpointCohorts<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for cohort in self.0 {
            sequence.serialize_element(&CheckpointCohort(cohort))?;
        }
        sequence.end()
    }
}

struct CheckpointCohort<'a>(&'a Cohort);

impl Serialize for CheckpointCohort<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_cohort(self.0, serializer, true)
    }
}

impl Serialize for Cohort {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_cohort(self, serializer, false)
    }
}

fn serialize_cohort<S: Serializer>(
    cohort: &Cohort,
    serializer: S,
    compact: bool,
) -> Result<S::Ok, S::Error> {
    let stages = cohort.stages();
    serialize_cohort_with_stages(cohort, &stages, serializer, compact)
}

fn serialize_cohort_with_stages<S: Serializer>(
    cohort: &Cohort,
    stages: &[StageView],
    serializer: S,
    compact: bool,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Digest<'a>(#[serde(with = "digest")] &'a [u8; 32]);
    let last_viable = stages
        .iter()
        .rev()
        .find(|stage| stage.candidates_with_survivors > 0)
        .map(|stage| stage.stage);
    let checkpointed = compact || cohort.checkpoint.is_some();
    let (omitted_links, omitted_hypotheses) = if compact {
        cohort.checkpoint_omissions()
    } else {
        cohort.checkpoint.as_ref().map_or((0, 0), |item| {
            (item.omitted_input_links, item.omitted_hypotheses)
        })
    };
    let inputs: &[RecoveryFunnelInput] = if compact { &[] } else { &cohort.inputs };
    let hypotheses: &[Hypothesis] = if compact { &[] } else { &cohort.hypotheses };
    let fields = if checkpointed { 12 } else { 9 };
    let mut state = serializer.serialize_struct(
        "Cohort",
        fields + usize::from(!cohort.admission_omissions.is_empty()),
    )?;
    state.serialize_field("source_sha256", &Digest(&cohort.identity.source_sha256))?;
    state.serialize_field("cohort_sha256", &Digest(&cohort.identity.cohort_sha256))?;
    state.serialize_field("sessions", &cohort.sessions)?;
    state.serialize_field("stages", stages)?;
    state.serialize_field("last_viable_stage", &last_viable)?;
    state.serialize_field(
        "input_limit_reached",
        &(cohort.input_limit_reached || omitted_links > 0),
    )?;
    state.serialize_field(
        "hypothesis_limit_reached",
        &(cohort.hypothesis_limit_reached || omitted_hypotheses > 0),
    )?;
    state.serialize_field("input_links", inputs)?;
    state.serialize_field("hypotheses", hypotheses)?;
    if !cohort.admission_omissions.is_empty() {
        state.serialize_field("admission_omissions", &cohort.admission_omissions)?;
    }
    if checkpointed {
        state.serialize_field("checkpoint_projection_version", &1_u32)?;
        state.serialize_field("checkpoint_omitted_input_links", &omitted_links)?;
        state.serialize_field("checkpoint_omitted_hypotheses", &omitted_hypotheses)?;
    }
    state.end()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CohortWire {
    #[serde(with = "digest")]
    source_sha256: [u8; 32],
    #[serde(with = "digest")]
    cohort_sha256: [u8; 32],
    #[serde(deserialize_with = "bounded_sessions")]
    sessions: Vec<u64>,
    #[serde(deserialize_with = "bounded_inputs")]
    input_links: Vec<RecoveryFunnelInput>,
    #[serde(deserialize_with = "bounded_hypotheses")]
    hypotheses: Vec<Hypothesis>,
    input_limit_reached: bool,
    hypothesis_limit_reached: bool,
    #[serde(default)]
    admission_omissions: AdmissionOmissions,
    #[serde(deserialize_with = "bounded_stages")]
    stages: Vec<StageView>,
    last_viable_stage: Option<RecoveryTransitionStage>,
    #[serde(default)]
    checkpoint_projection_version: Option<u32>,
    #[serde(default)]
    checkpoint_omitted_input_links: u64,
    #[serde(default)]
    checkpoint_omitted_hypotheses: u64,
}

impl<'de> Deserialize<'de> for Cohort {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CohortWire::deserialize(deserializer)?;
        let omitted = usize::try_from(wire.checkpoint_omitted_hypotheses)
            .unwrap_or(MAX_HYPOTHESES)
            .min(MAX_HYPOTHESES);
        let candidate_bound = wire
            .hypotheses
            .len()
            .saturating_add(omitted)
            .min(MAX_HYPOTHESES);
        let cohort_candidate_bound = wire
            .hypotheses
            .iter()
            .filter(|item| item.stage == RecoveryTransitionStage::Cohort)
            .count()
            .saturating_add(omitted)
            .min(MAX_HYPOTHESES);
        let checkpoint = match wire.checkpoint_projection_version {
            None if wire.checkpoint_omitted_input_links == 0
                && wire.checkpoint_omitted_hypotheses == 0 =>
            {
                None
            }
            Some(1)
                if valid_checkpoint_stages(
                    &wire.stages,
                    wire.last_viable_stage,
                    candidate_bound,
                    cohort_candidate_bound,
                    wire.admission_omissions.count(),
                ) && (wire.checkpoint_omitted_input_links == 0 || wire.input_limit_reached)
                    && (wire.checkpoint_omitted_hypotheses == 0
                        || wire.hypothesis_limit_reached) =>
            {
                Some(CheckpointBaseline {
                    stages: wire.stages,
                    omitted_input_links: wire.checkpoint_omitted_input_links,
                    omitted_hypotheses: wire.checkpoint_omitted_hypotheses,
                })
            }
            _ => {
                return Err(de::Error::custom(
                    "invalid recovery funnel checkpoint projection",
                ));
            }
        };
        let mut candidate_keys = std::collections::BTreeSet::new();
        if !strictly_ordered(&wire.sessions)
            || !strictly_ordered(&wire.input_links)
            || !strictly_ordered(&wire.hypotheses)
            || wire.hypotheses.iter().any(|item| {
                item.outcomes == 0
                    || item.outcomes >= (1_u32 << RecoveryTransitionOutcome::ALL.len())
                    || !candidate_keys.insert((
                        item.stage,
                        item.input_batch_sha256,
                        item.task_sha256,
                    ))
            })
            || wire
                .input_links
                .iter()
                .any(|item| wire.sessions.binary_search(&item.session_node_id).is_err())
        {
            return Err(de::Error::custom("invalid recovery funnel cohort"));
        }
        let candidate_indices = unique_candidate_indices(&wire.hypotheses);
        Ok(Self {
            identity: RecoveryFunnelIdentity {
                source_sha256: wire.source_sha256,
                cohort_sha256: wire.cohort_sha256,
            },
            sessions: wire.sessions,
            inputs: wire.input_links,
            hypotheses: wire.hypotheses,
            candidate_indices,
            input_limit_reached: wire.input_limit_reached,
            hypothesis_limit_reached: wire.hypothesis_limit_reached,
            admission_omissions: wire.admission_omissions,
            checkpoint,
        })
    }
}

fn valid_checkpoint_stages(
    stages: &[StageView],
    last_viable: Option<RecoveryTransitionStage>,
    candidate_bound: usize,
    cohort_candidate_bound: usize,
    admission_omissions: usize,
) -> bool {
    stages.len() == RecoveryTransitionStage::ALL.len()
        && stages
            .iter()
            .zip(RecoveryTransitionStage::ALL)
            .all(|(row, stage)| {
                let bound = if stage == RecoveryTransitionStage::Cohort {
                    cohort_candidate_bound.saturating_add(admission_omissions)
                } else {
                    candidate_bound
                };
                row.stage == stage
                    && row.observed_candidates <= bound
                    && (stage != RecoveryTransitionStage::Cohort
                        || row.candidates_with_survivors <= cohort_candidate_bound)
                    && [
                        row.candidates_with_survivors,
                        row.rejected_candidates,
                        row.input_contradictions,
                        row.omitted_candidates,
                        row.unsupported_candidates,
                    ]
                    .into_iter()
                    .all(|count| count <= row.observed_candidates)
                    && row
                        .no_survivor_reasons
                        .iter()
                        .enumerate()
                        .all(|(index, reason)| {
                            row.no_survivor_reasons
                                .iter()
                                .take(index)
                                .all(|prior| prior != reason)
                        })
                    && (stage == RecoveryTransitionStage::Schema
                        || row.no_survivor_reasons.is_empty())
                    && (row.observed_candidates > 0 || row.no_survivor_reasons.is_empty())
                    && (row.search_complete_within_plan != Some(true)
                        || (stage == RecoveryTransitionStage::Schema
                            && row.observed_candidates > 0
                            && row.omitted_candidates == 0
                            && row.unsupported_candidates == 0))
            })
        && stages
            .iter()
            .rev()
            .find(|row| row.candidates_with_survivors > 0)
            .map(|row| row.stage)
            == last_viable
}

pub(in crate::job::recovery_transition) fn bounded_cohorts<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Cohort>, D::Error> {
    bounded_vec::<D, Cohort, MAX_COHORTS>(deserializer)
}

fn bounded_sessions<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u64>, D::Error> {
    bounded_vec::<D, u64, MAX_SESSIONS>(deserializer)
}

fn bounded_inputs<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<RecoveryFunnelInput>, D::Error> {
    bounded_vec::<D, RecoveryFunnelInput, MAX_RECOVERY_FUNNEL_INPUTS>(deserializer)
}

fn bounded_hypotheses<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Hypothesis>, D::Error> {
    bounded_vec::<D, Hypothesis, MAX_HYPOTHESES>(deserializer)
}

fn bounded_stages<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<StageView>, D::Error> {
    bounded_vec::<D, StageView, 8>(deserializer)
}

pub(super) fn bounded_no_survivor_reasons<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<NoSurvivorReason>, D::Error> {
    bounded_vec::<D, NoSurvivorReason, 3>(deserializer)
}

fn bounded_vec<'de, D: Deserializer<'de>, T: Deserialize<'de>, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    crate::job::deserialize_bounded_vec::<D, T, MAX>(deserializer, "recovery funnel limit exceeded")
}
