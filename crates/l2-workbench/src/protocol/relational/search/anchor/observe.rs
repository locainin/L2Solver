use super::super::{
    super::model::{
        RelationalCoordinateBasis, RelationalLengthField, RelationalRecordSample,
        RelationalTransformError, RelationalTransformLimits,
    },
    input::{SelectorIndex, SessionGroup},
    locator::LocatorCandidate,
};
use crate::{
    integer::decode_unsigned,
    job::{Job, Phase},
    protocol::{
        ByteRange, MessageRole, MessageSample,
        observation::{
            ObservationInput, ObservationLimits, ObservationPlan, ObservationProvenance,
            RegionObservation, SampleRange, observe_regions,
        },
    },
};
use std::collections::BTreeMap;

pub(super) struct SeedView<'a> {
    pub(super) sample_index: usize,
    pub(super) sample: u64,
    pub(super) bytes: &'a [u8],
    pub(super) context: crate::protocol::MessageContext,
    pub(super) seed_end: usize,
    pub(super) source_range: ByteRange,
    pub(super) identity: String,
    pub(super) omitted_tail_bytes: bool,
}

#[derive(Clone, Copy)]
struct SeedViewRequest {
    seed_length: usize,
    declared_length: RelationalLengthField,
    observation_span: usize,
    requested_span: usize,
}

#[derive(Clone)]
pub(super) struct RepeatedMarker {
    pub(super) range: ByteRange,
    pub(super) bytes: Vec<u8>,
}

pub(super) fn anchor_signature(
    direction: crate::protocol::Direction,
    views: &[SeedView<'_>],
) -> (crate::protocol::Direction, Vec<(usize, usize)>) {
    (
        direction,
        views
            .iter()
            .map(|view| (view.sample_index, view.seed_end))
            .collect(),
    )
}

pub(super) fn relative_observation_span(
    limits: RelationalTransformLimits,
    marker_width: usize,
) -> usize {
    let marker_end = limits.max_marker_offset.saturating_add(marker_width);
    let payload_end = limits.max_locator_offset.saturating_add(1);
    marker_end.max(payload_end)
}

pub(super) const fn region_coverage_complete(
    coverage: crate::protocol::observation::ObservationCoverage,
) -> bool {
    coverage.omitted_samples == 0
        && coverage.omitted_contexts == 0
        && coverage.omitted_context_bytes == 0
        && coverage.omitted_origins == 0
        && coverage.omitted_origin_checks == 0
        && coverage.omitted_region_ranges == 0
        && coverage.omitted_region_values == 0
        && coverage.omitted_region_occurrences == 0
        && coverage.unscoped_region_occurrences == 0
        && coverage.untestable_region_occurrences == 0
}

pub(super) fn seed_views<'a>(
    samples: &[RelationalRecordSample<'a>],
    groups: &[SessionGroup],
    indexes: &[SelectorIndex],
    seed_locator: &LocatorCandidate,
    observation_span: usize,
    requested_span: usize,
) -> Result<Option<Vec<SeedView<'a>>>, RelationalTransformError> {
    let Some(seed_length) = seed_locator
        .locator
        .value_length
        .filter(|length| *length > 0)
    else {
        return Ok(None);
    };
    let Some(declared_length) = seed_locator.locator.declared_length else {
        return Ok(None);
    };
    if seed_locator.locator.coordinate_basis != RelationalCoordinateBasis::MessageStartV1 {
        return Ok(None);
    }
    let mut views = Vec::new();
    views
        .try_reserve_exact(groups.len())
        .map_err(|_| RelationalTransformError::AllocationFailed)?;
    let request = SeedViewRequest {
        seed_length,
        declared_length,
        observation_span,
        requested_span,
    };
    for group_index in 0..groups.len() {
        let Some(view) = seed_view_for_group(samples, indexes, group_index, seed_locator, request)
        else {
            return Ok(None);
        };
        views.push(view);
    }
    Ok(Some(views))
}

fn seed_view_for_group<'a>(
    samples: &[RelationalRecordSample<'a>],
    indexes: &[SelectorIndex],
    group_index: usize,
    seed_locator: &LocatorCandidate,
    request: SeedViewRequest,
) -> Option<SeedView<'a>> {
    let selected = indexes
        .get(group_index)
        .and_then(|index| index.get(&seed_locator.selector))
        .filter(|selected| selected.len() == 1)?;
    let sample_index = selected.first().copied()?;
    let sample = samples.get(sample_index)?;
    if sample.context.direction != seed_locator.locator.direction {
        return None;
    }
    let seed_end = seed_locator
        .locator
        .value_offset
        .checked_add(request.seed_length)?;
    let seed_bytes = sample
        .bytes
        .get(seed_locator.locator.value_offset..seed_end)?;
    let field = request.declared_length;
    let field_end = field.offset.checked_add(field.width.byte_length())?;
    let field_bytes = sample.bytes.get(field.offset..field_end)?;
    if decode_unsigned(
        field_bytes,
        field.byte_order == crate::protocol::ByteOrder::LittleEndian,
    ) != u64::try_from(seed_bytes.len()).ok()
    {
        return None;
    }
    let tail_start = seed_end;
    let available_tail_length = sample.bytes.len().saturating_sub(tail_start);
    let requested_tail_end = tail_start.saturating_add(request.observation_span);
    let tail_end = sample.bytes.len().min(requested_tail_end);
    let tail = sample.bytes.get(tail_start..tail_end)?;
    if tail.is_empty() {
        return None;
    }
    Some(SeedView {
        sample_index,
        sample: sample.sample,
        bytes: tail,
        context: sample.context.clone(),
        seed_end,
        source_range: ByteRange {
            start: tail_start,
            end: tail_end,
        },
        identity: format!("relational-message-{}", sample.sample),
        omitted_tail_bytes: request.requested_span > request.observation_span
            && available_tail_length > request.observation_span,
    })
}

pub(super) fn observe_seed_tails(
    views: &[SeedView<'_>],
    limits: RelationalTransformLimits,
    marker_width: usize,
    observation_work_limit: usize,
    job: Option<&Job>,
) -> Result<(crate::protocol::observation::ObservationReport, bool), RelationalTransformError> {
    let defaults = ObservationLimits::default();
    let span = views
        .iter()
        .map(|view| view.bytes.len())
        .max()
        .unwrap_or_default();
    let mut observation_limits = defaults;
    observation_limits.max_samples = defaults.max_samples.min(views.len());
    observation_limits.max_message_bytes = defaults.max_message_bytes.min(span);
    observation_limits.max_total_bytes = defaults
        .max_total_bytes
        .min(span.saturating_mul(views.len()));
    observation_limits.max_work_units = defaults.max_work_units.min(observation_work_limit);
    observation_limits.max_region_width = defaults.max_region_width.min(marker_width);
    let inputs = observation_inputs(views)?;
    let (region_ranges, ranges_complete) = seed_tail_ranges(views, limits, marker_width, job)?;
    let report = observe_regions(
        &inputs,
        &ObservationPlan {
            region_ranges,
            limits: observation_limits,
        },
    )
    .map_err(|_| RelationalTransformError::InvalidPlan("seed-relative byte observation failed"))?;
    Ok((report, ranges_complete))
}

fn observation_inputs<'view, 'data: 'view>(
    views: &'view [SeedView<'data>],
) -> Result<Vec<ObservationInput<'view>>, RelationalTransformError> {
    let mut inputs = Vec::new();
    inputs
        .try_reserve_exact(views.len())
        .map_err(|_| RelationalTransformError::AllocationFailed)?;
    for view in views {
        inputs.push(view_sample(view, &view.identity));
    }
    Ok(inputs)
}

fn seed_tail_ranges(
    views: &[SeedView<'_>],
    limits: RelationalTransformLimits,
    marker_width: usize,
    job: Option<&Job>,
) -> Result<(Vec<SampleRange>, bool), RelationalTransformError> {
    let maximum_region_ranges = ObservationLimits::default().max_region_ranges;
    let mut region_ranges = Vec::new();
    region_ranges
        .try_reserve(maximum_region_ranges.min(views.len().saturating_mul(32)))
        .map_err(|_| RelationalTransformError::AllocationFailed)?;
    let mut ranges_complete = true;
    let common_tail_length = views
        .iter()
        .map(|view| view.bytes.len())
        .min()
        .unwrap_or_default();
    if common_tail_length == 0 {
        return Ok((region_ranges, ranges_complete));
    }
    let last_marker_offset = limits
        .max_marker_offset
        .min(common_tail_length.saturating_sub(1));
    'regions: for marker_offset in 0..=last_marker_offset {
        if let Some(job) = job {
            job.check_cancelled()
                .map_err(RelationalTransformError::from)?;
            if marker_offset == 0 || marker_offset % 128 == 0 {
                match job.set_current(
                    Phase::TransformDiscovery,
                    format!("observing anchored marker ranges: {marker_offset}"),
                ) {
                    Ok(()) | Err(crate::job::JobError::PhaseNotInProgress(_)) => {}
                    Err(error) => return Err(RelationalTransformError::from(error)),
                }
            }
        }
        let available_width = common_tail_length.saturating_sub(marker_offset);
        for width in 1..=marker_width.min(available_width) {
            let Some(end) = marker_offset.checked_add(width) else {
                ranges_complete = false;
                break 'regions;
            };
            let additional_ranges = views.len();
            if region_ranges.len().saturating_add(additional_ranges) > maximum_region_ranges {
                ranges_complete = false;
                break 'regions;
            }
            region_ranges
                .try_reserve_exact(additional_ranges)
                .map_err(|_| RelationalTransformError::AllocationFailed)?;
            region_ranges.extend(views.iter().map(|view| SampleRange {
                sample: view.sample,
                range: ByteRange {
                    start: marker_offset,
                    end,
                },
            }));
        }
    }
    Ok((region_ranges, ranges_complete))
}

fn view_sample<'view, 'data: 'view>(
    view: &'view SeedView<'data>,
    identity: &'view str,
) -> ObservationInput<'view> {
    ObservationInput {
        message: MessageSample {
            sample: view.sample,
            role: MessageRole::Unclassified,
            bytes: view.bytes,
            context: Some(view.context.clone()),
        },
        provenance: ObservationProvenance::Derived {
            identity,
            range: view.source_range,
        },
    }
}

pub(super) fn repeated_markers(
    report: &crate::protocol::observation::ObservationReport,
    views: &[SeedView<'_>],
) -> Vec<RepeatedMarker> {
    let expected_samples: std::collections::BTreeSet<u64> =
        views.iter().map(|view| view.sample).collect();
    let mut regions_by_range: BTreeMap<ByteRange, Vec<&RegionObservation>> = BTreeMap::new();
    for region in &report.regions {
        regions_by_range
            .entry(region.range)
            .or_default()
            .push(region);
    }
    regions_by_range
        .into_iter()
        .filter_map(|(range, regions)| {
            repeated_region_value(
                &regions,
                &report.byte_observations,
                range,
                &expected_samples,
            )
            .map(|bytes| RepeatedMarker { range, bytes })
        })
        .collect()
}

fn repeated_region_value(
    regions: &[&RegionObservation],
    observations: &[crate::protocol::observation::ByteObservation],
    range: ByteRange,
    expected_samples: &std::collections::BTreeSet<u64>,
) -> Option<Vec<u8>> {
    let mut sample_values = BTreeMap::new();
    for region in regions {
        for value in &region.values {
            for observation_index in &value.observation_indices {
                let observation = observations.get(*observation_index)?;
                if observation.range != range || observation.bytes != value.bytes {
                    return None;
                }
                if expected_samples.contains(&observation.sample) {
                    sample_values.insert(observation.sample, value.bytes.as_slice());
                }
            }
        }
    }
    let first = *sample_values.values().next()?;
    (sample_values.len() == expected_samples.len()
        && sample_values.values().all(|value| **value == *first))
    .then(|| first.to_vec())
}
