//! Constant-bounded transition summary aggregation, checkpoint projection, and serialization

use super::{
    checkpoint,
    funnel::{
        self, FunnelOmissionReason, RecoveryFunnelEvent, RecoveryFunnelIdentity,
        RecoveryFunnelRegistration,
    },
    publication,
    types::{
        MAX_RECORDS, RecoveryCandidateSample, RecoveryPublicationSourceBasis, RecoveryTransition,
        RecoveryTransitionOutcome, RecoveryTransitionRecord, RecoveryTransitionSample,
        RecoveryTransitionStage,
    },
};
use crate::job::{MemoryLease, deserialize_bounded_unique_vec};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Constant-bounded event counts and examples for a recovery job
///
/// These are observed transitions, not an exhaustive history or proof of ground truth
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecoveryTransitionSummary {
    pub(super) records: Vec<RecoveryTransitionRecord>,
    pub(super) funnel: funnel::Funnel,
    pub(super) checkpoint_omitted_transition_records: u64,
}

#[derive(Serialize)]
struct SummaryWire<R, F> {
    records: R,
    #[serde(flatten)]
    funnel: F,
    #[serde(skip_serializing_if = "Option::is_none")]
    publication_attribution: Option<publication::Attribution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_projection_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_omitted_transition_records: Option<u64>,
}

impl Serialize for RecoveryTransitionSummary {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let publication_attribution = publication::attribution(self, false, false);
        let publication_incomplete = publication_attribution
            .as_ref()
            .is_some_and(|coverage| !coverage.complete);
        SummaryWire {
            records: &self.records,
            funnel: self.funnel.view(publication_incomplete),
            publication_attribution,
            checkpoint_projection_version: (self.checkpoint_omitted_transition_records > 0
                || self.funnel.has_checkpoint_projection())
            .then_some(1),
            checkpoint_omitted_transition_records: (self.checkpoint_omitted_transition_records > 0)
                .then_some(self.checkpoint_omitted_transition_records),
        }
        .serialize(serializer)
    }
}

pub(in crate::job) struct CheckpointSummary<'a> {
    summary: &'a RecoveryTransitionSummary,
    include_cohorts: bool,
}

struct CheckpointRecords<'a> {
    records: &'a [RecoveryTransitionRecord],
    include_all: bool,
}

impl Serialize for CheckpointRecords<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.records.iter().filter(|record| {
            self.include_all || record.stage == RecoveryTransitionStage::Publication
        }))
    }
}

impl Serialize for CheckpointSummary<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let newly_omitted = if self.include_cohorts {
            0
        } else {
            self.summary
                .records
                .iter()
                .filter(|record| record.stage != RecoveryTransitionStage::Publication)
                .count()
        };
        let omitted = self
            .summary
            .checkpoint_omitted_transition_records
            .saturating_add(u64::try_from(newly_omitted).unwrap_or(u64::MAX));
        SummaryWire {
            records: CheckpointRecords {
                records: &self.summary.records,
                include_all: self.include_cohorts,
            },
            funnel: self.summary.funnel.checkpoint_view(self.include_cohorts),
            publication_attribution: publication::attribution(
                self.summary,
                true,
                newly_omitted > 0,
            ),
            checkpoint_projection_version: Some(1),
            checkpoint_omitted_transition_records: (omitted > 0).then_some(omitted),
        }
        .serialize(serializer)
    }
}

impl RecoveryTransitionSummary {
    pub(in crate::job) fn funnel_cohort_count(&self) -> usize {
        self.funnel.cohorts().len()
    }

    pub(in crate::job) fn progress_copy(&self) -> Self {
        // One sample per stage and outcome is bounded independently of input size
        Self {
            records: self.records.clone(),
            funnel: self.funnel.progress_copy(),
            checkpoint_omitted_transition_records: self.checkpoint_omitted_transition_records,
        }
    }

    pub(in crate::job) fn snapshot_copy(&self, cohort_limit: usize, memory_limit: usize) -> Self {
        Self {
            records: self.records.clone(),
            funnel: self.funnel.snapshot_copy(cohort_limit, memory_limit),
            checkpoint_omitted_transition_records: self.checkpoint_omitted_transition_records,
        }
    }

    pub(in crate::job) const fn checkpoint_view(
        &self,
        include_cohorts: bool,
    ) -> CheckpointSummary<'_> {
        CheckpointSummary {
            summary: self,
            include_cohorts,
        }
    }

    pub(in crate::job) fn limit_checkpoint(&mut self) {
        let maximum = checkpoint::MAX_DIAGNOSTIC_BYTES;
        if checkpoint::encoded_fits(self, maximum) {
            return;
        }
        self.funnel.compact_checkpoint();
        if checkpoint::encoded_fits(self, maximum) {
            return;
        }
        self.omit_checkpoint_details();
    }

    pub(in crate::job) fn project_result(&mut self, retain_cohorts: bool) {
        if retain_cohorts {
            // Keep stage counts while omitting candidate identities from the receipt
            self.funnel.compact_checkpoint();
        } else {
            // Preserve transition records while reporting the receipt-only omission
            self.funnel.omit_cohorts(FunnelOmissionReason::ReceiptSize);
        }
    }

    fn omit_checkpoint_details(&mut self) {
        let previous_records = self.records.len();
        // Keep the bounded publication examples needed to describe missing correlation
        self.records
            .retain(|record| record.stage == RecoveryTransitionStage::Publication);
        let omitted_records = previous_records - self.records.len();
        self.checkpoint_omitted_transition_records = self
            .checkpoint_omitted_transition_records
            .saturating_add(u64::try_from(omitted_records).unwrap_or(u64::MAX));
        self.funnel
            .omit_cohorts(FunnelOmissionReason::CheckpointSize);
    }

    pub(in crate::job) fn freeze_funnel(&mut self, memory: Option<MemoryLease>) {
        self.funnel.freeze(memory);
    }

    pub(in crate::job) fn thaw_funnel(&mut self, cohort_limit: usize, memory_limit: usize) {
        self.funnel.thaw(cohort_limit, memory_limit);
    }

    pub(in crate::job) fn has_funnel_cohort(&self, identity: RecoveryFunnelIdentity) -> bool {
        self.funnel.contains(identity)
    }

    pub(in crate::job) const fn omit_funnel_registration(&mut self, reason: FunnelOmissionReason) {
        self.funnel.omit(reason, 1);
    }

    /// Returns records ordered by stage and outcome
    #[must_use]
    pub fn records(&self) -> &[RecoveryTransitionRecord] {
        &self.records
    }

    pub(in crate::job) fn record(&mut self, event: RecoveryTransition) {
        self.merge_record(RecoveryTransitionRecord {
            stage: event.stage,
            outcome: event.outcome,
            count: 1,
            sample: event.sample,
        });
        if event.stage == RecoveryTransitionStage::Publication
            && let Some(RecoveryTransitionSample::Publication(sample)) = event.sample
        {
            self.funnel.record_publication(event.outcome, sample);
        }
    }

    pub(in crate::job) fn merge(&mut self, other: Self) {
        self.checkpoint_omitted_transition_records = self
            .checkpoint_omitted_transition_records
            .saturating_add(other.checkpoint_omitted_transition_records);
        for record in other.records {
            self.merge_record(record);
        }
        self.funnel.merge(other.funnel);
        // Publication may arrive before or after the independently checkpointed Case work
        for record in &self.records {
            if record.stage == RecoveryTransitionStage::Publication
                && let Some(RecoveryTransitionSample::Publication(sample)) = record.sample
            {
                self.funnel.record_publication(record.outcome, sample);
            }
        }
    }

    pub(in crate::job) fn register_cohort(&mut self, registration: RecoveryFunnelRegistration<'_>) {
        self.funnel.register(registration);
    }

    pub(in crate::job) fn record_funnel_candidate(&mut self, event: RecoveryFunnelEvent<'_>) {
        self.funnel.record(event);
    }

    pub(in crate::job) fn record_funnel_cohort_candidate(
        &mut self,
        identity: RecoveryFunnelIdentity,
        stage: RecoveryTransitionStage,
        outcome: RecoveryTransitionOutcome,
        candidate: RecoveryCandidateSample,
    ) {
        self.funnel
            .record_for_cohort(identity, stage, outcome, candidate);
    }

    fn merge_record(&mut self, record: RecoveryTransitionRecord) {
        if let Some(existing) = self
            .records
            .iter_mut()
            .find(|existing| existing.stage == record.stage && existing.outcome == record.outcome)
        {
            existing.count = existing.count.saturating_add(record.count);
            // A stable sample makes checkpoints independent of worker update order
            if let Some(sample) = record.sample {
                existing.sample = Some(existing.sample.map_or(sample, |current| {
                    match sample_quality(&sample).cmp(&sample_quality(&current)) {
                        std::cmp::Ordering::Greater => sample,
                        std::cmp::Ordering::Less => current,
                        std::cmp::Ordering::Equal => current.min(sample),
                    }
                }));
            }
        } else if self.records.len() < MAX_RECORDS {
            self.records.push(record);
            self.records
                .sort_unstable_by_key(|record| (record.stage, record.outcome));
        }
    }
}

fn sample_quality(sample: &RecoveryTransitionSample) -> u8 {
    match sample {
        RecoveryTransitionSample::Candidate(_) => 0,
        RecoveryTransitionSample::Cohort(sample) => {
            u8::from(sample.source_sha256.is_some()) * 2 + u8::from(sample.input_node_id.is_some())
        }
        RecoveryTransitionSample::Publication(sample) => {
            let source = match sample.source_basis {
                RecoveryPublicationSourceBasis::Unavailable => 0,
                RecoveryPublicationSourceBasis::RequestedIdentity => 2,
                RecoveryPublicationSourceBasis::StagedManifest => 4,
            };
            source + u8::from(sample.artifact.is_some())
        }
    }
}

impl<'de> Deserialize<'de> for RecoveryTransitionSummary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireSummary {
            #[serde(default)]
            records: BoundedRecords,
            #[serde(default, deserialize_with = "funnel::bounded_cohorts")]
            cohorts: Vec<funnel::Cohort>,
            #[serde(default)]
            funnel_omitted_events: u64,
            #[serde(default)]
            funnel_omission_reasons: Option<funnel::FunnelOmissionReasons>,
            #[serde(default)]
            funnel_stages: Option<de::IgnoredAny>,
            #[serde(default)]
            publication_attribution: Option<de::IgnoredAny>,
            #[serde(default)]
            checkpoint_projection_version: Option<u32>,
            #[serde(default)]
            checkpoint_omitted_transition_records: u64,
        }
        let wire = WireSummary::deserialize(deserializer)?;
        let _ = wire.funnel_stages;
        let _ = wire.publication_attribution;
        let omission_reasons = wire.funnel_omission_reasons.unwrap_or_else(|| {
            funnel::FunnelOmissionReasons::from_legacy(wire.funnel_omitted_events)
        });
        if omission_reasons.total() != wire.funnel_omitted_events {
            return Err(de::Error::custom(
                "recovery funnel omission counts disagree",
            ));
        }
        let mut records = wire.records.0;
        records.sort_unstable_by_key(|record| (record.stage, record.outcome));
        let mut identities = std::collections::BTreeSet::new();
        for cohort in &wire.cohorts {
            if !identities.insert(cohort.identity()) {
                return Err(de::Error::custom("duplicate recovery funnel cohort"));
            }
        }
        let mut cohorts = wire.cohorts;
        cohorts.sort_unstable_by_key(funnel::Cohort::identity);
        let funnel = funnel::Funnel::from_checkpoint(cohorts, omission_reasons);
        if !matches!(wire.checkpoint_projection_version, None | Some(1))
            || (wire.checkpoint_projection_version.is_none()
                && (wire.checkpoint_omitted_transition_records != 0
                    || funnel.has_checkpoint_projection()))
        {
            return Err(de::Error::custom(
                "invalid recovery funnel projection version",
            ));
        }
        Ok(Self {
            records,
            funnel,
            checkpoint_omitted_transition_records: wire.checkpoint_omitted_transition_records,
        })
    }
}

#[derive(Default)]
struct BoundedRecords(Vec<RecoveryTransitionRecord>);

impl<'de> Deserialize<'de> for BoundedRecords {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_bounded_unique_vec::<D, RecoveryTransitionRecord, MAX_RECORDS>(
            deserializer,
            "at most MAX_RECORDS unique recovery transition records",
            "duplicate recovery transition category",
            "too many recovery transition categories",
            |existing, record| existing.stage == record.stage && existing.outcome == record.outcome,
        )
        .map(Self)
    }
}
