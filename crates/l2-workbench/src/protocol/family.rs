//! Bounded message-family selectors learned from repeated training observations

mod model;
mod selectors;

pub use model::{
    DEFAULT_MAX_FAMILY_RANGES, DEFAULT_MAX_FAMILY_REPORT_BYTES, DEFAULT_MAX_FAMILY_SAMPLES,
    DEFAULT_MAX_FAMILY_SELECTORS, DEFAULT_MAX_FAMILY_VALUES, MessageFamily, MessageFamilyError,
    MessageFamilyLimits, MessageFamilyReport, MessageFamilySelector, UnassignedFamilyObservation,
    UnassignedFamilyReason,
};

use super::observation::{
    ByteObservation, ObservationInput, ObservationLimits, ObservationOrigin, ObservationPlan,
    ObservationProvenance, RegionObservation, RegionValue, SampleRange, observe_regions,
};
use super::{
    ByteRange, MAX_MESSAGE_BYTES, MAX_PROTOCOL_BYTES, MAX_PROTOCOL_SAMPLES, MessageSample,
};
use selectors::{selector_order, selector_size, selectors_from_observations};
use std::collections::BTreeSet;
use std::mem::size_of;

const FAMILY_INPUT_IDENTITY: &str = "message-family-input";

/// Learn exact message-family selectors from repeated training observations
///
/// The selector values come only from `training_samples`. Held-out values can match
/// those frozen values, but never create a new family. A value needs support from
/// multiple training sessions within one source/scope/direction cohort
///
/// # Errors
/// Returns an error for invalid limits, missing or repeated training identifiers,
/// observation failures, or bounded allocation failures
pub fn discover_message_families(
    samples: &[MessageSample<'_>],
    training_samples: &[u64],
    limits: MessageFamilyLimits,
) -> Result<MessageFamilyReport, MessageFamilyError> {
    validate_limits(limits)?;
    if samples.len() > MAX_PROTOCOL_SAMPLES {
        return Err(MessageFamilyError::TooManySamples {
            count: samples.len(),
            maximum: MAX_PROTOCOL_SAMPLES,
        });
    }
    let training_ids = training_id_set(samples, training_samples)?;
    let admitted = admit_samples(samples, &training_ids, limits.max_samples)?;
    let observation_inputs = observation_inputs(admitted.samples.as_slice())?;
    let range_plan = candidate_ranges(admitted.samples.as_slice(), limits)?;
    let CandidateRangePlan {
        ranges: region_ranges,
        omissions,
    } = range_plan;
    let observation_limits = observation_limits(limits, region_ranges.len());
    let observation_plan = ObservationPlan {
        region_ranges,
        limits: observation_limits,
    };
    // Family selection needs exact region facts, not unrelated length hypotheses
    let observations = observe_regions(&observation_inputs, &observation_plan)?;
    finish_family_report(
        samples,
        &training_ids,
        &admitted,
        observations,
        omissions,
        limits,
    )
}

struct AdmittedSamples<'a> {
    samples: Vec<MessageSample<'a>>,
    training_count: usize,
    omitted_training: usize,
    omitted_heldout: usize,
}

fn admit_samples<'a>(
    samples: &[MessageSample<'a>],
    training_ids: &BTreeSet<u64>,
    maximum: usize,
) -> Result<AdmittedSamples<'a>, MessageFamilyError> {
    let mut admitted = Vec::new();
    admitted
        .try_reserve_exact(maximum.min(samples.len()))
        .map_err(|_| MessageFamilyError::AllocationFailed {
            field: "admitted family samples",
        })?;
    for sample in samples
        .iter()
        .filter(|sample| training_ids.contains(&sample.sample))
        .take(maximum)
    {
        admitted.push(sample.clone());
    }
    let admitted_training_count = admitted.len();
    for sample in samples
        .iter()
        .filter(|sample| !training_ids.contains(&sample.sample))
        .take(maximum.saturating_sub(admitted.len()))
    {
        admitted.push(sample.clone());
    }
    let admitted_heldout_count = admitted.len().saturating_sub(admitted_training_count);
    Ok(AdmittedSamples {
        samples: admitted,
        training_count: admitted_training_count,
        omitted_training: training_ids.len().saturating_sub(admitted_training_count),
        omitted_heldout: samples
            .len()
            .saturating_sub(training_ids.len())
            .saturating_sub(admitted_heldout_count),
    })
}

fn finish_family_report(
    samples: &[MessageSample<'_>],
    training_ids: &BTreeSet<u64>,
    admitted: &AdmittedSamples<'_>,
    observations: super::observation::ObservationReport,
    omissions: RangeOmissions,
    limits: MessageFamilyLimits,
) -> Result<MessageFamilyReport, MessageFamilyError> {
    let admitted_training_count = admitted.training_count;
    let admitted_heldout_count = admitted
        .samples
        .len()
        .saturating_sub(admitted_training_count);
    let observation_coverage = observations.coverage;
    let mut selectors = selectors_from_observations(
        samples,
        admitted.samples.as_slice(),
        training_ids,
        &observations,
        limits,
        admitted.omitted_training,
    )?;
    selectors.sort_unstable_by(selector_order);

    let omitted_by_selector_limit = selectors.len().saturating_sub(limits.max_selectors);
    selectors.truncate(limits.max_selectors);
    let mut complete = observations.coverage.complete
        && omissions.range_limit == 0
        && omissions.report_budget == 0;
    let mut report_bytes_retained = observations.coverage.report_bytes_retained;
    let mut omitted_selectors = omitted_by_selector_limit;
    let mut keep_count = 0_usize;
    for selector in &selectors {
        let Some(next_total) = report_bytes_retained.checked_add(selector_size(selector)) else {
            break;
        };
        if next_total > limits.max_report_bytes {
            break;
        }
        report_bytes_retained = next_total;
        keep_count += 1;
    }
    if keep_count < selectors.len() {
        omitted_selectors = omitted_selectors.saturating_add(selectors.len() - keep_count);
        selectors.truncate(keep_count);
        complete = false;
    }
    let retained_selectors = selectors;
    if omitted_selectors > 0
        || observation_coverage.omitted_samples > 0
        || retained_selectors
            .iter()
            .any(|selector| selector.omitted_families > 0)
    {
        complete = false;
    }

    Ok(MessageFamilyReport {
        selectors: retained_selectors,
        observations,
        observation_coverage,
        samples_seen: samples.len(),
        training_samples: admitted_training_count,
        heldout_samples: admitted_heldout_count,
        omitted_candidate_ranges: omissions.range_limit,
        omitted_report_budget_ranges: omissions.report_budget,
        omitted_selectors,
        report_bytes_retained,
        complete: complete && admitted.omitted_training == 0 && admitted.omitted_heldout == 0,
    })
}

const fn validate_limits(limits: MessageFamilyLimits) -> Result<(), MessageFamilyError> {
    if limits.max_samples == 0
        || limits.max_message_bytes == 0
        || limits.max_total_bytes == 0
        || limits.max_selector_width == 0
        || limits.min_training_sessions_per_family == 0
        || limits.max_candidate_ranges == 0
        || limits.max_selectors == 0
        || limits.max_families_per_selector == 0
        || limits.max_work_units == 0
        || limits.max_report_bytes < 2
        || limits.max_samples > DEFAULT_MAX_FAMILY_SAMPLES
        || limits.max_message_bytes > MAX_MESSAGE_BYTES
        || limits.max_total_bytes > MAX_PROTOCOL_BYTES
        || limits.max_selector_offset > 255
        || limits.max_selector_width > 256
        || limits.max_candidate_ranges > DEFAULT_MAX_FAMILY_RANGES
        || limits.max_selectors > DEFAULT_MAX_FAMILY_SELECTORS
        || limits.max_families_per_selector > DEFAULT_MAX_FAMILY_VALUES
        || limits.max_report_bytes > DEFAULT_MAX_FAMILY_REPORT_BYTES
    {
        return Err(MessageFamilyError::InvalidLimits);
    }
    Ok(())
}

fn training_id_set(
    samples: &[MessageSample<'_>],
    training_samples: &[u64],
) -> Result<BTreeSet<u64>, MessageFamilyError> {
    let mut input_ids = BTreeSet::new();
    for sample in samples {
        if !input_ids.insert(sample.sample) {
            return Err(MessageFamilyError::DuplicateInputSample {
                sample: sample.sample,
            });
        }
    }
    let mut ids = BTreeSet::new();
    for sample in training_samples {
        if !ids.insert(*sample) {
            return Err(MessageFamilyError::DuplicateTrainingSample { sample: *sample });
        }
        if !input_ids.contains(sample) {
            return Err(MessageFamilyError::MissingTrainingSample { sample: *sample });
        }
    }
    Ok(ids)
}

fn observation_inputs<'a>(
    samples: &'a [MessageSample<'a>],
) -> Result<Vec<ObservationInput<'a>>, MessageFamilyError> {
    let mut inputs = Vec::new();
    inputs
        .try_reserve_exact(samples.len())
        .map_err(|_| MessageFamilyError::AllocationFailed {
            field: "message-family observation inputs",
        })?;
    for sample in samples {
        // Derived provenance requires a non-empty byte range; empty samples carry no observable ranges
        let provenance = if sample.bytes.is_empty() {
            ObservationProvenance::Literal { mappings: &[] }
        } else {
            ObservationProvenance::Derived {
                identity: FAMILY_INPUT_IDENTITY,
                range: ByteRange {
                    start: 0,
                    end: sample.bytes.len(),
                },
            }
        };
        inputs.push(ObservationInput {
            message: sample.clone(),
            provenance,
        });
    }
    Ok(inputs)
}

#[derive(Clone, Copy)]
struct RangeOmissions {
    range_limit: usize,
    report_budget: usize,
}

struct CandidateRangePlan {
    ranges: Vec<SampleRange>,
    omissions: RangeOmissions,
}

fn candidate_ranges(
    samples: &[MessageSample<'_>],
    limits: MessageFamilyLimits,
) -> Result<CandidateRangePlan, MessageFamilyError> {
    let possible_widths = limits
        .max_selector_offset
        .checked_add(1)
        .and_then(|offsets| offsets.checked_mul(limits.max_selector_width))
        .ok_or(MessageFamilyError::InvalidLimits)?;
    let possible_ranges = possible_widths
        .checked_mul(samples.len())
        .ok_or(MessageFamilyError::InvalidLimits)?;
    let complete_width_count = limits.max_candidate_ranges / samples.len().max(1);
    let range_limited_widths = possible_widths.min(complete_width_count);
    let retained_width_count = if range_limited_widths > 1 && !samples.is_empty() {
        range_limited_widths.min(report_safe_range_count(samples, limits).max(1))
    } else {
        range_limited_widths
    };
    let retained_ranges = retained_width_count
        .checked_mul(samples.len())
        .ok_or(MessageFamilyError::InvalidLimits)?;
    let mut ranges = Vec::new();
    ranges.try_reserve_exact(retained_ranges).map_err(|_| {
        MessageFamilyError::AllocationFailed {
            field: "family selector ranges",
        }
    })?;
    let mut candidate_index = 0_usize;
    'offsets: for offset in 0..=limits.max_selector_offset {
        for width in 1..=limits.max_selector_width {
            if candidate_index >= retained_width_count {
                break 'offsets;
            }
            let end = offset
                .checked_add(width)
                .ok_or(MessageFamilyError::InvalidLimits)?;
            for sample in samples {
                ranges.push(SampleRange {
                    sample: sample.sample,
                    range: ByteRange { start: offset, end },
                });
            }
            candidate_index = candidate_index.saturating_add(1);
        }
    }
    let range_limited_pairs = range_limited_widths
        .checked_mul(samples.len())
        .ok_or(MessageFamilyError::InvalidLimits)?;
    Ok(CandidateRangePlan {
        ranges,
        omissions: RangeOmissions {
            range_limit: possible_ranges - range_limited_pairs,
            report_budget: range_limited_pairs - retained_ranges,
        },
    })
}

fn report_safe_range_count(samples: &[MessageSample<'_>], limits: MessageFamilyLimits) -> usize {
    // Reserve enough space for complete observations and worst-case distinct values
    let per_range = samples.iter().try_fold(0_usize, |total, sample| {
        let context_bytes = sample.context.as_ref().map_or(0, |context| {
            context.source.len().saturating_add(context.scope.len())
        });
        let occurrence = size_of::<ByteObservation>()
            .checked_add(size_of::<ObservationOrigin>())?
            .checked_add(FAMILY_INPUT_IDENTITY.len())?
            .checked_add(limits.max_selector_width)?
            .checked_add(context_bytes.checked_mul(2)?)?
            .checked_add(size_of::<RegionObservation>())?
            .checked_add(size_of::<RegionValue>())?
            .checked_add(limits.max_selector_width)?
            .checked_add(size_of::<usize>())?;
        total.checked_add(occurrence)
    });
    per_range
        .filter(|bytes| *bytes > 0)
        .map_or(0, |bytes| (limits.max_report_bytes / 2) / bytes)
}

fn observation_limits(limits: MessageFamilyLimits, range_count: usize) -> ObservationLimits {
    ObservationLimits {
        max_samples: limits.max_samples,
        max_message_bytes: limits.max_message_bytes,
        max_total_bytes: limits.max_total_bytes,
        max_prefix_offset: 0,
        max_hypotheses: 64,
        max_work_units: limits.max_work_units,
        max_byte_observations: range_count.saturating_mul(5).max(1),
        max_constraints: limits.max_samples.saturating_mul(64),
        max_region_ranges: range_count.max(1),
        max_region_width: limits.max_selector_width,
        max_region_values: range_count.max(1),
        max_region_occurrences: range_count.max(1),
        max_report_bytes: limits.max_report_bytes / 2,
        ..ObservationLimits::default()
    }
}

#[cfg(test)]
#[path = "../../tests/protocol/family_unit.rs"]
mod b9_tests;
