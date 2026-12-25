use super::budget::{can_retain_report, consume_work, reserve_work};
use super::error::ObservationError;
use super::model::{
    ByteObservation, ObservationCohort, ObservationCoverage, ObservationInput, ObservationLimits,
    RegionCoverage, RegionObservation, RegionValue, SampleRange,
};
use super::provenance::copy_bytes;
use super::validation::region_ranges_for_sample;
use crate::protocol::{ByteRange, MessageContext};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::mem::size_of;

#[derive(Default)]
pub(super) struct CohortInterner {
    cohorts: Vec<ObservationCohort>,
    by_cohort: BTreeMap<ObservationCohort, usize>,
    last_id: Option<usize>,
}

impl CohortInterner {
    fn intern(&mut self, context: &MessageContext) -> Result<usize, ObservationError> {
        if let Some(last_id) = self.last_id
            && let Some(last) = self.cohorts.get(last_id)
            && last.matches(context)
        {
            return Ok(last_id);
        }
        let cohort = ObservationCohort::from(context);
        if let Some(&id) = self.by_cohort.get(&cohort) {
            self.last_id = Some(id);
            return Ok(id);
        }
        let id = self.cohorts.len();
        self.cohorts
            .try_reserve(1)
            .map_err(|_| ObservationError::AllocationFailed {
                field: "observation cohorts",
            })?;
        self.cohorts.push(cohort.clone());
        self.by_cohort.insert(cohort, id);
        self.last_id = Some(id);
        Ok(id)
    }

    fn into_cohorts(self) -> Vec<ObservationCohort> {
        self.cohorts
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RegionRequestRecord {
    cohort_id: usize,
    range: ByteRange,
    sample: u64,
    outcome: RegionRequestOutcome,
}

#[derive(Clone, Copy, Debug)]
enum RegionRequestOutcome {
    Observed { observation_index: usize },
    Untestable,
    Omitted,
}

pub(super) fn collect_region_records(
    input: &ObservationInput<'_>,
    region_ranges: &[SampleRange],
    fact_indices: &[(ByteRange, usize)],
    limits: ObservationLimits,
    coverage: &mut ObservationCoverage,
    cohorts: &mut CohortInterner,
    records: &mut Vec<RegionRequestRecord>,
) -> Result<(), ObservationError> {
    let mut sample_cohort_id = None;
    for sample_range in region_ranges_for_sample(region_ranges, input.message.sample)? {
        if let Some(record) = collect_region_record(
            input,
            sample_range,
            fact_indices,
            limits,
            coverage,
            cohorts,
            &mut sample_cohort_id,
        )? {
            push_region_record(records, record)?;
        }
    }
    Ok(())
}

fn collect_region_record(
    input: &ObservationInput<'_>,
    sample_range: &SampleRange,
    fact_indices: &[(ByteRange, usize)],
    limits: ObservationLimits,
    coverage: &mut ObservationCoverage,
    cohorts: &mut CohortInterner,
    sample_cohort_id: &mut Option<usize>,
) -> Result<Option<RegionRequestRecord>, ObservationError> {
    if !consume_work(coverage, limits.max_work_units) {
        coverage.omitted_region_occurrences = coverage.omitted_region_occurrences.saturating_add(1);
        return Ok(None);
    }
    let Some(context) = input.message.context.as_ref() else {
        omit_unscoped_region(coverage);
        return Ok(None);
    };
    if context.source.is_empty()
        || context.scope.is_empty()
        || context.source.len() > limits.max_identity_bytes
        || context.scope.len() > limits.max_identity_bytes
    {
        omit_unscoped_region(coverage);
        return Ok(None);
    }
    // Session stays on the byte fact while source, scope, and direction form the comparison key
    let cohort_id = if let Some(id) = *sample_cohort_id {
        id
    } else {
        let id = cohorts.intern(context)?;
        *sample_cohort_id = Some(id);
        id
    };
    let width = sample_range
        .range
        .end
        .checked_sub(sample_range.range.start)
        .ok_or(ObservationError::InvalidRange {
            range: sample_range.range,
        })?;
    let outcome = if width > limits.max_region_width {
        RegionRequestOutcome::Omitted
    } else if sample_range.range.end > input.message.bytes.len() {
        coverage.untestable_region_occurrences =
            coverage.untestable_region_occurrences.saturating_add(1);
        RegionRequestOutcome::Untestable
    } else if let Ok(index) =
        fact_indices.binary_search_by_key(&sample_range.range, |(range, _)| *range)
        && let Some((_, observation_index)) = fact_indices.get(index)
    {
        RegionRequestOutcome::Observed {
            observation_index: *observation_index,
        }
    } else {
        RegionRequestOutcome::Omitted
    };
    Ok(Some(RegionRequestRecord {
        cohort_id,
        range: sample_range.range,
        sample: sample_range.sample,
        outcome,
    }))
}

const fn omit_unscoped_region(coverage: &mut ObservationCoverage) {
    coverage.unscoped_region_occurrences = coverage.unscoped_region_occurrences.saturating_add(1);
    coverage.omitted_region_occurrences = coverage.omitted_region_occurrences.saturating_add(1);
    coverage.complete = false;
}
fn push_region_record(
    records: &mut Vec<RegionRequestRecord>,
    record: RegionRequestRecord,
) -> Result<(), ObservationError> {
    records
        .try_reserve(1)
        .map_err(|_| ObservationError::AllocationFailed {
            field: "region request records",
        })?;
    records.push(record);
    Ok(())
}
pub(super) fn build_regions(
    mut records: Vec<RegionRequestRecord>,
    cohorts: CohortInterner,
    observations: &[ByteObservation],
    limits: ObservationLimits,
    coverage: &mut ObservationCoverage,
    output: &mut Vec<RegionObservation>,
) -> Result<(), ObservationError> {
    let Some(sort_work) = estimate_sort_work(records.len(), 1) else {
        omit_region_records(records, coverage);
        return Ok(());
    };
    if !reserve_work(coverage, sort_work, limits.max_work_units) {
        omit_region_records(records, coverage);
        return Ok(());
    }
    let cohorts = cohorts.into_cohorts();
    let ranks = cohort_ranks(&cohorts)?;
    records.sort_by_key(|record| {
        (
            ranks.get(record.cohort_id).copied().unwrap_or(usize::MAX),
            record.range,
            record.sample,
        )
    });
    let mut records = records.into_iter().peekable();
    while let Some(first) = records.next() {
        let cohort_id = first.cohort_id;
        let range = first.range;
        let mut records_in_group = Vec::new();
        records_in_group
            .try_reserve(1)
            .map_err(|_| ObservationError::AllocationFailed {
                field: "region group records",
            })?;
        records_in_group.push(first);
        while records
            .peek()
            .is_some_and(|next| next.cohort_id == cohort_id && next.range == range)
        {
            if let Some(record) = records.next() {
                records_in_group.try_reserve(1).map_err(|_| {
                    ObservationError::AllocationFailed {
                        field: "region group records",
                    }
                })?;
                records_in_group.push(record);
            }
        }
        let Some(cohort) = cohorts.get(cohort_id).cloned() else {
            return Err(ObservationError::InvalidPlan);
        };
        let Some(region) = build_region(
            cohort,
            range,
            records_in_group,
            observations,
            limits,
            coverage,
        )?
        else {
            continue;
        };
        output
            .try_reserve(1)
            .map_err(|_| ObservationError::AllocationFailed {
                field: "region observations",
            })?;
        output.push(region);
    }
    Ok(())
}

fn cohort_ranks(cohorts: &[ObservationCohort]) -> Result<Vec<usize>, ObservationError> {
    let mut order = Vec::new();
    order
        .try_reserve_exact(cohorts.len())
        .map_err(|_| ObservationError::AllocationFailed {
            field: "observation cohort order",
        })?;
    order.extend(0..cohorts.len());
    order.sort_by(|&left, &right| cohorts.get(left).cmp(&cohorts.get(right)));
    let mut ranks = Vec::new();
    ranks
        .try_reserve_exact(cohorts.len())
        .map_err(|_| ObservationError::AllocationFailed {
            field: "observation cohort ranks",
        })?;
    ranks.resize(cohorts.len(), 0);
    for (rank, cohort_id) in order.into_iter().enumerate() {
        if let Some(slot) = ranks.get_mut(cohort_id) {
            *slot = rank;
        }
    }
    Ok(ranks)
}

fn build_region(
    cohort: ObservationCohort,
    range: ByteRange,
    mut records: Vec<RegionRequestRecord>,
    observations: &[ByteObservation],
    limits: ObservationLimits,
    coverage: &mut ObservationCoverage,
) -> Result<Option<RegionObservation>, ObservationError> {
    let cost = size_of::<RegionObservation>()
        .saturating_add(cohort.source.len())
        .saturating_add(cohort.scope.len());
    if !can_retain_report(coverage, cost, limits) {
        coverage.complete = false;
        for record in records {
            if matches!(record.outcome, RegionRequestOutcome::Untestable) {
                continue;
            }
            increment_omitted_region(coverage);
        }
        return Ok(None);
    }
    coverage.report_bytes_retained = coverage.report_bytes_retained.saturating_add(cost);
    let mut region = RegionObservation {
        cohort,
        range,
        values: Vec::new(),
        coverage: RegionCoverage::default(),
    };
    let Some(sort_work) = estimate_sort_work(records.len(), range.end - range.start) else {
        omit_group_records(records, &mut region, coverage);
        return Ok(Some(region));
    };
    if !reserve_work(coverage, sort_work, limits.max_work_units) {
        omit_group_records(records, &mut region, coverage);
        return Ok(Some(region));
    }
    records.sort_by(|left, right| {
        compare_region_values(left, right, observations)
            .then_with(|| left.sample.cmp(&right.sample))
    });
    let mut last_value_index = None;
    let mut last_value_retained = false;
    for record in records {
        region.coverage.requested_occurrences =
            region.coverage.requested_occurrences.saturating_add(1);
        match record.outcome {
            RegionRequestOutcome::Untestable => {
                region.coverage.untestable_occurrences =
                    region.coverage.untestable_occurrences.saturating_add(1);
            }
            RegionRequestOutcome::Omitted => {
                region.coverage.omitted_occurrences =
                    region.coverage.omitted_occurrences.saturating_add(1);
                increment_omitted_region(coverage);
            }
            RegionRequestOutcome::Observed { observation_index } => {
                retain_region_occurrence(
                    observation_index,
                    observations,
                    limits,
                    &mut region,
                    &mut last_value_index,
                    &mut last_value_retained,
                    coverage,
                )?;
            }
        }
    }
    Ok(Some(region))
}

fn estimate_sort_work(items: usize, value_width: usize) -> Option<usize> {
    if items < 2 {
        return Some(0);
    }
    let levels = usize::BITS - (items - 1).leading_zeros();
    items
        .checked_mul(usize::try_from(levels).ok()?)?
        .checked_mul(value_width)
}

fn omit_region_records(records: Vec<RegionRequestRecord>, coverage: &mut ObservationCoverage) {
    for record in records {
        if !matches!(record.outcome, RegionRequestOutcome::Untestable) {
            increment_omitted_region(coverage);
        }
    }
}

fn omit_group_records(
    records: Vec<RegionRequestRecord>,
    region: &mut RegionObservation,
    coverage: &mut ObservationCoverage,
) {
    for record in records {
        region.coverage.requested_occurrences =
            region.coverage.requested_occurrences.saturating_add(1);
        if matches!(record.outcome, RegionRequestOutcome::Untestable) {
            region.coverage.untestable_occurrences =
                region.coverage.untestable_occurrences.saturating_add(1);
        } else {
            omit_region_occurrence(region, coverage);
        }
    }
}

fn retain_region_occurrence(
    observation_index: usize,
    observations: &[ByteObservation],
    limits: ObservationLimits,
    region: &mut RegionObservation,
    last_value_index: &mut Option<usize>,
    last_value_retained: &mut bool,
    coverage: &mut ObservationCoverage,
) -> Result<(), ObservationError> {
    let Some(observation) = observations.get(observation_index) else {
        omit_region_occurrence(region, coverage);
        return Ok(());
    };
    if coverage.region_occurrences_retained >= limits.max_region_occurrences {
        omit_region_occurrence(region, coverage);
        return Ok(());
    }
    let Some(same_value) = compare_region_value(
        *last_value_index,
        observation,
        observations,
        limits,
        coverage,
    ) else {
        omit_region_occurrence(region, coverage);
        return Ok(());
    };
    // Singleton groups remain in the report so consumers can apply their own support rules
    if !same_value {
        *last_value_index = Some(observation_index);
        *last_value_retained =
            retain_region_value(observation_index, observation, limits, region, coverage)?;
        if !*last_value_retained {
            omit_region_occurrence(region, coverage);
        }
        return Ok(());
    }
    if !*last_value_retained {
        omit_region_occurrence(region, coverage);
        return Ok(());
    }
    retain_occurrence_index(observation_index, limits, region, coverage)
}

fn compare_region_value(
    previous_index: Option<usize>,
    observation: &ByteObservation,
    observations: &[ByteObservation],
    limits: ObservationLimits,
    coverage: &mut ObservationCoverage,
) -> Option<bool> {
    let Some(previous) = previous_index.and_then(|index| observations.get(index)) else {
        return Some(false);
    };
    if previous.bytes.len() != observation.bytes.len() {
        return Some(false);
    }
    reserve_work(coverage, observation.bytes.len(), limits.max_work_units)
        .then(|| previous.bytes == observation.bytes)
}

fn retain_region_value(
    observation_index: usize,
    observation: &ByteObservation,
    limits: ObservationLimits,
    region: &mut RegionObservation,
    coverage: &mut ObservationCoverage,
) -> Result<bool, ObservationError> {
    let value_cost = size_of::<RegionValue>().saturating_add(observation.bytes.len());
    let first_occurrence_cost = size_of::<usize>();
    let total_cost = value_cost.saturating_add(first_occurrence_cost);
    let fits = coverage.region_values_retained < limits.max_region_values
        && can_retain_report(coverage, total_cost, limits)
        && reserve_work(
            coverage,
            observation.bytes.len().saturating_add(1),
            limits.max_work_units,
        );
    if !fits {
        coverage.omitted_region_values = coverage.omitted_region_values.saturating_add(1);
        coverage.complete = false;
        return Ok(false);
    }
    let bytes = copy_bytes(&observation.bytes, "region value bytes")?;
    let mut observation_indices = Vec::new();
    observation_indices
        .try_reserve(1)
        .map_err(|_| ObservationError::AllocationFailed {
            field: "region occurrence indices",
        })?;
    region
        .values
        .try_reserve(1)
        .map_err(|_| ObservationError::AllocationFailed {
            field: "region value groups",
        })?;
    observation_indices.push(observation_index);
    coverage.report_bytes_retained = coverage.report_bytes_retained.saturating_add(total_cost);
    coverage.region_values_retained = coverage.region_values_retained.saturating_add(1);
    region.coverage.observed_occurrences = region.coverage.observed_occurrences.saturating_add(1);
    coverage.region_occurrences_retained = coverage.region_occurrences_retained.saturating_add(1);
    region.values.push(RegionValue {
        bytes,
        observation_indices,
    });
    Ok(true)
}

fn retain_occurrence_index(
    observation_index: usize,
    limits: ObservationLimits,
    region: &mut RegionObservation,
    coverage: &mut ObservationCoverage,
) -> Result<(), ObservationError> {
    let occurrence_cost = size_of::<usize>();
    if coverage.region_occurrences_retained >= limits.max_region_occurrences
        || !can_retain_report(coverage, occurrence_cost, limits)
        || !reserve_work(coverage, 1, limits.max_work_units)
    {
        omit_region_occurrence(region, coverage);
        return Ok(());
    }
    let Some(value) = region.values.last_mut() else {
        omit_region_occurrence(region, coverage);
        return Ok(());
    };
    value
        .observation_indices
        .try_reserve(1)
        .map_err(|_| ObservationError::AllocationFailed {
            field: "region occurrence indices",
        })?;
    value.observation_indices.push(observation_index);
    region.coverage.observed_occurrences = region.coverage.observed_occurrences.saturating_add(1);
    coverage.region_occurrences_retained = coverage.region_occurrences_retained.saturating_add(1);
    coverage.report_bytes_retained = coverage
        .report_bytes_retained
        .saturating_add(occurrence_cost);
    Ok(())
}

const fn omit_region_occurrence(
    region: &mut RegionObservation,
    coverage: &mut ObservationCoverage,
) {
    region.coverage.omitted_occurrences = region.coverage.omitted_occurrences.saturating_add(1);
    increment_omitted_region(coverage);
}

const fn increment_omitted_region(coverage: &mut ObservationCoverage) {
    coverage.omitted_region_occurrences = coverage.omitted_region_occurrences.saturating_add(1);
    coverage.complete = false;
}

fn compare_region_values(
    left: &RegionRequestRecord,
    right: &RegionRequestRecord,
    observations: &[ByteObservation],
) -> Ordering {
    match (left.outcome, right.outcome) {
        (
            RegionRequestOutcome::Observed {
                observation_index: left_index,
            },
            RegionRequestOutcome::Observed {
                observation_index: right_index,
            },
        ) => {
            let left_bytes = observations
                .get(left_index)
                .map(|observation| observation.bytes.as_slice())
                .unwrap_or_default();
            let right_bytes = observations
                .get(right_index)
                .map(|observation| observation.bytes.as_slice())
                .unwrap_or_default();
            left_bytes.cmp(right_bytes)
        }
        _ => region_outcome_order(left.outcome).cmp(&region_outcome_order(right.outcome)),
    }
}

const fn region_outcome_order(outcome: RegionRequestOutcome) -> u8 {
    match outcome {
        RegionRequestOutcome::Observed { .. } => 0,
        RegionRequestOutcome::Untestable => 1,
        RegionRequestOutcome::Omitted => 2,
    }
}

#[cfg(test)]
mod b8_region_tests {
    use super::*;
    use crate::protocol::observation::analyze::observe_regions;
    use crate::protocol::observation::model::{ObservationPlan, ObservationProvenance};
    use crate::protocol::observation::provenance::byte_observation_cost;
    use crate::protocol::{Direction, MessageRole, MessageSample};
    use std::error::Error;

    type TestResult = Result<(), Box<dyn Error>>;

    fn ctx(source: &str, session: u64) -> MessageContext {
        MessageContext {
            source: source.to_owned(),
            scope: "tcp".to_owned(),
            session,
            direction: Direction::FirstToSecond,
        }
    }

    #[test]
    fn tight_region_budget_charges_first_occurrence_once_without_empty_region_value() -> TestResult
    {
        let bytes = [0xaa_u8, 0xbb];
        let input = ObservationInput {
            message: MessageSample {
                sample: 1,
                role: MessageRole::Unclassified,
                bytes: &bytes,
                context: Some(ctx("src", 1)),
            },
            provenance: ObservationProvenance::Literal { mappings: &[] },
        };
        let baseline = observe_regions(
            std::slice::from_ref(&input),
            &ObservationPlan {
                region_ranges: vec![SampleRange {
                    sample: 1,
                    range: ByteRange { start: 0, end: 2 },
                }],
                limits: ObservationLimits::default(),
            },
        )?;
        let first_fact = baseline
            .byte_observations
            .first()
            .ok_or("baseline observation missing")?;
        let obs_cost = byte_observation_cost(first_fact);
        let region_cost = size_of::<RegionObservation>() + "src".len() + "tcp".len();
        let value_and_first_occurrence_cost =
            size_of::<RegionValue>() + bytes.len() + size_of::<usize>();
        let exact_budget = obs_cost + region_cost + value_and_first_occurrence_cost;
        assert_eq!(baseline.coverage.report_bytes_retained, exact_budget);

        let tight = observe_regions(
            &[input],
            &ObservationPlan {
                region_ranges: vec![SampleRange {
                    sample: 1,
                    range: ByteRange { start: 0, end: 2 },
                }],
                limits: ObservationLimits {
                    max_report_bytes: exact_budget,
                    ..ObservationLimits::default()
                },
            },
        )?;
        assert!(tight.coverage.complete);
        assert_eq!(tight.coverage.report_bytes_retained, exact_budget);
        assert_eq!(tight.regions.len(), 1);
        let region = tight.regions.first().ok_or("region missing")?;
        assert_eq!(region.values.len(), 1);
        let value = region.values.first().ok_or("value missing")?;
        assert_eq!(value.observation_indices, [0]);
        Ok(())
    }

    #[test]
    fn max_region_values_is_enforced_globally_across_region_groups() -> TestResult {
        let bytes = [0x11_u8, 0x22];
        let inputs = [
            ObservationInput {
                message: MessageSample {
                    sample: 1,
                    role: MessageRole::Unclassified,
                    bytes: &bytes,
                    context: Some(ctx("src-a", 1)),
                },
                provenance: ObservationProvenance::Literal { mappings: &[] },
            },
            ObservationInput {
                message: MessageSample {
                    sample: 2,
                    role: MessageRole::Unclassified,
                    bytes: &bytes,
                    context: Some(ctx("src-b", 2)),
                },
                provenance: ObservationProvenance::Literal { mappings: &[] },
            },
        ];
        let report = observe_regions(
            &inputs,
            &ObservationPlan {
                region_ranges: vec![
                    SampleRange {
                        sample: 1,
                        range: ByteRange { start: 0, end: 1 },
                    },
                    SampleRange {
                        sample: 2,
                        range: ByteRange { start: 0, end: 1 },
                    },
                ],
                limits: ObservationLimits {
                    max_region_values: 1,
                    ..ObservationLimits::default()
                },
            },
        )?;
        assert_eq!(report.coverage.region_values_retained, 1);
        assert_eq!(report.coverage.omitted_region_values, 1);
        assert!(!report.coverage.complete);
        let retained_values: usize = report
            .regions
            .iter()
            .map(|region| region.values.len())
            .sum();
        assert_eq!(retained_values, 1);
        assert!(report.regions.iter().all(|region| {
            region
                .values
                .iter()
                .all(|value| !value.observation_indices.is_empty())
        }));
        Ok(())
    }
}
