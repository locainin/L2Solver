use std::collections::BTreeSet;
use std::mem::size_of;

use super::model::{
    MessageFamily, MessageFamilyError, MessageFamilyLimits, MessageFamilySelector,
    UnassignedFamilyObservation, UnassignedFamilyReason,
};
use crate::protocol::observation::{
    ByteObservation, ObservationCohort, ObservationReport, RegionObservation,
};
use crate::protocol::{ByteRange, MessageSample};

pub(super) fn selectors_from_observations(
    all_samples: &[MessageSample<'_>],
    admitted_samples: &[MessageSample<'_>],
    training_ids: &BTreeSet<u64>,
    observations: &ObservationReport,
    limits: MessageFamilyLimits,
    omitted_training_samples: usize,
) -> Result<Vec<MessageFamilySelector>, MessageFamilyError> {
    let mut selectors = Vec::new();
    selectors
        .try_reserve(
            observations
                .regions
                .len()
                .min(limits.max_selectors.saturating_mul(4)),
        )
        .map_err(|_| MessageFamilyError::AllocationFailed {
            field: "family selectors",
        })?;
    for region in &observations.regions {
        let selector = selector_from_region(
            region,
            observations.byte_observations.as_slice(),
            all_samples,
            admitted_samples,
            training_ids,
            limits,
            omitted_training_samples,
        )?;
        if let Some(selector) = selector {
            selectors
                .try_reserve(1)
                .map_err(|_| MessageFamilyError::AllocationFailed {
                    field: "family selectors",
                })?;
            selectors.push(selector);
        }
    }
    Ok(selectors)
}

fn selector_from_region(
    region: &RegionObservation,
    byte_observations: &[ByteObservation],
    all_samples: &[MessageSample<'_>],
    admitted_samples: &[MessageSample<'_>],
    training_ids: &BTreeSet<u64>,
    limits: MessageFamilyLimits,
    omitted_training_samples: usize,
) -> Result<Option<MessageFamilySelector>, MessageFamilyError> {
    let training_cohort = training_cohort_size(all_samples, training_ids, &region.cohort);
    if training_cohort < limits.min_training_sessions_per_family {
        return Ok(None);
    }
    let (mut families, seen_training) = supported_families(
        region,
        byte_observations,
        training_ids,
        limits.min_training_sessions_per_family,
    )?;
    if families.is_empty() {
        return Ok(None);
    }
    families.sort_unstable_by(|left, right| {
        right
            .training_sessions
            .len()
            .cmp(&left.training_sessions.len())
            .then_with(|| left.value.cmp(&right.value))
    });
    let omitted_families = families
        .len()
        .saturating_sub(limits.max_families_per_selector);
    let omitted_values = if families.len() > limits.max_families_per_selector {
        families
            .drain(limits.max_families_per_selector..)
            .map(|family| family.value)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let retained_samples = observations_by_sample(region, byte_observations)?;
    // Training-only isolation: held-out omissions or short messages must not discard training selectors
    let training_coverage_complete =
        omitted_training_samples == 0 && seen_training.len() == training_cohort;
    if !training_coverage_complete {
        return Ok(None);
    }
    let unassigned = unassigned_observations(
        admitted_samples,
        &region.cohort,
        region.range,
        &families,
        omitted_values.as_slice(),
        &retained_samples,
        training_ids,
    );
    Ok(Some(MessageFamilySelector {
        cohort: region.cohort.clone(),
        range: region.range,
        families,
        unassigned,
        training_coverage_complete,
        omitted_families,
    }))
}

fn training_cohort_size(
    samples: &[MessageSample<'_>],
    training_ids: &BTreeSet<u64>,
    cohort: &ObservationCohort,
) -> usize {
    samples
        .iter()
        .filter(|sample| {
            training_ids.contains(&sample.sample)
                && sample
                    .context
                    .as_ref()
                    .is_some_and(|context| cohort.matches(context))
        })
        .count()
}

fn supported_families(
    region: &RegionObservation,
    byte_observations: &[ByteObservation],
    training_ids: &BTreeSet<u64>,
    minimum_sessions: usize,
) -> Result<(Vec<MessageFamily>, BTreeSet<u64>), MessageFamilyError> {
    let mut seen_training = BTreeSet::new();
    let mut families = Vec::new();
    for value in &region.values {
        let (training, heldout) = observations_for_value(
            value.observation_indices.as_slice(),
            byte_observations,
            training_ids,
            &region.cohort,
        )?;
        add_training_samples(&training, byte_observations, &mut seen_training)?;
        if let Some(family) = message_family(
            value.bytes.as_slice(),
            training,
            heldout,
            byte_observations,
            minimum_sessions,
        )? {
            families.push(family);
        }
    }
    Ok((families, seen_training))
}

fn add_training_samples(
    indices: &[usize],
    byte_observations: &[ByteObservation],
    samples: &mut BTreeSet<u64>,
) -> Result<(), MessageFamilyError> {
    for index in indices {
        let sample = byte_observations
            .get(*index)
            .ok_or(MessageFamilyError::InvalidObservationReport)?
            .sample;
        samples.insert(sample);
    }
    Ok(())
}

fn message_family(
    value: &[u8],
    training: Vec<usize>,
    heldout: Vec<usize>,
    byte_observations: &[ByteObservation],
    minimum_sessions: usize,
) -> Result<Option<MessageFamily>, MessageFamilyError> {
    let mut training_sessions = session_ids(&training, byte_observations)?;
    if training_sessions.len() < minimum_sessions {
        return Ok(None);
    }
    training_sessions.sort_unstable();
    let mut training_samples = sample_ids(&training, byte_observations)?;
    training_samples.sort_unstable();
    let mut heldout_samples = sample_ids(&heldout, byte_observations)?;
    heldout_samples.sort_unstable();
    let mut heldout_sessions = session_ids(&heldout, byte_observations)?;
    heldout_sessions.sort_unstable();
    Ok(Some(MessageFamily {
        value: value.to_vec(),
        training_samples,
        training_sessions,
        heldout_samples,
        heldout_sessions,
        training_observation_indices: training,
        heldout_observation_indices: heldout,
    }))
}

fn observations_for_value(
    indices: &[usize],
    byte_observations: &[ByteObservation],
    training_ids: &BTreeSet<u64>,
    cohort: &ObservationCohort,
) -> Result<(Vec<usize>, Vec<usize>), MessageFamilyError> {
    let mut training = Vec::new();
    let mut heldout = Vec::new();
    for index in indices {
        let observation = byte_observations
            .get(*index)
            .ok_or(MessageFamilyError::InvalidObservationReport)?;
        if !observation
            .context
            .as_ref()
            .is_some_and(|context| cohort.matches(context))
        {
            continue;
        }
        if training_ids.contains(&observation.sample) {
            training.push(*index);
        } else {
            heldout.push(*index);
        }
    }
    Ok((training, heldout))
}

fn sample_ids(
    indices: &[usize],
    byte_observations: &[ByteObservation],
) -> Result<Vec<u64>, MessageFamilyError> {
    indices
        .iter()
        .map(|index| {
            byte_observations
                .get(*index)
                .map(|observation| observation.sample)
                .ok_or(MessageFamilyError::InvalidObservationReport)
        })
        .collect()
}

fn session_ids(
    indices: &[usize],
    byte_observations: &[ByteObservation],
) -> Result<Vec<u64>, MessageFamilyError> {
    let mut sessions = BTreeSet::new();
    for index in indices {
        let session = byte_observations
            .get(*index)
            .and_then(|observation| observation.context.as_ref())
            .map(|context| context.session)
            .ok_or(MessageFamilyError::InvalidObservationReport)?;
        sessions.insert(session);
    }
    Ok(sessions.into_iter().collect())
}

fn observations_by_sample(
    region: &RegionObservation,
    byte_observations: &[ByteObservation],
) -> Result<Vec<(u64, usize, Vec<u8>)>, MessageFamilyError> {
    let mut facts = Vec::new();
    for value in &region.values {
        for index in &value.observation_indices {
            let observation = byte_observations
                .get(*index)
                .ok_or(MessageFamilyError::InvalidObservationReport)?;
            facts.push((observation.sample, *index, value.bytes.clone()));
        }
    }
    facts.sort_unstable_by_key(|fact| fact.0);
    Ok(facts)
}

fn unassigned_observations(
    samples: &[MessageSample<'_>],
    cohort: &ObservationCohort,
    range: ByteRange,
    families: &[MessageFamily],
    omitted_values: &[Vec<u8>],
    retained_samples: &[(u64, usize, Vec<u8>)],
    training_ids: &BTreeSet<u64>,
) -> Vec<UnassignedFamilyObservation> {
    let mut unassigned = Vec::new();
    for sample in samples.iter().filter(|sample| {
        sample
            .context
            .as_ref()
            .is_some_and(|context| cohort.matches(context))
    }) {
        let fact = retained_samples
            .binary_search_by_key(&sample.sample, |(sample_id, _, _)| *sample_id)
            .ok()
            .and_then(|index| retained_samples.get(index));
        if fact.is_some_and(|(_, _, value)| families.iter().any(|family| family.value == *value)) {
            continue;
        }
        let (value, observation_index, reason) = if let Some((_, index, value)) = fact {
            let reason = if omitted_values.iter().any(|omitted| omitted == value) {
                UnassignedFamilyReason::FamilyLimit
            } else if training_ids.contains(&sample.sample) {
                UnassignedFamilyReason::InsufficientTrainingSupport
            } else {
                UnassignedFamilyReason::UnseenValue
            };
            (Some(value.clone()), Some(*index), reason)
        } else {
            let bytes = sample.bytes.get(range.start..range.end);
            let reason = if bytes.is_some() {
                UnassignedFamilyReason::ObservationOmitted
            } else {
                UnassignedFamilyReason::RangeUnavailable
            };
            (bytes.map(<[u8]>::to_vec), None, reason)
        };
        unassigned.push(UnassignedFamilyObservation {
            sample: sample.sample,
            value,
            reason,
            observation_index,
        });
    }
    unassigned
}

pub(super) fn selector_order(
    left: &MessageFamilySelector,
    right: &MessageFamilySelector,
) -> std::cmp::Ordering {
    left.cohort
        .cmp(&right.cohort)
        .then_with(|| left.range.cmp(&right.range))
}

pub(super) fn selector_size(selector: &MessageFamilySelector) -> usize {
    let base = size_of::<MessageFamilySelector>()
        .saturating_add(selector.cohort.source.len())
        .saturating_add(selector.cohort.scope.len())
        .saturating_add(
            selector
                .families
                .len()
                .saturating_mul(size_of::<MessageFamily>()),
        )
        .saturating_add(
            selector
                .unassigned
                .len()
                .saturating_mul(size_of::<UnassignedFamilyObservation>()),
        );
    let base = selector.unassigned.iter().fold(base, |total, observation| {
        total.saturating_add(observation.value.as_ref().map_or(0, Vec::len))
    });
    selector.families.iter().fold(base, |total, family| {
        total
            .saturating_add(family.value.len())
            .saturating_add(
                family
                    .training_samples
                    .len()
                    .saturating_add(family.training_sessions.len())
                    .saturating_add(family.heldout_samples.len())
                    .saturating_add(family.heldout_sessions.len())
                    .saturating_mul(size_of::<u64>()),
            )
            .saturating_add(
                family
                    .training_observation_indices
                    .len()
                    .saturating_add(family.heldout_observation_indices.len())
                    .saturating_mul(size_of::<usize>()),
            )
    })
}
