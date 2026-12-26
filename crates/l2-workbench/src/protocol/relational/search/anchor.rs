mod observe;

use super::{
    super::model::{
        RelationalByteRangeLocator, RelationalCoordinateBasis, RelationalRecordSample,
        RelationalTransformError, RelationalTransformLimits,
    },
    input::{SelectorIndex, SessionGroup},
    locator::LocatorCandidate,
};
use crate::{
    job::{Counter, Job, Phase},
    protocol::observation::ObservationLimits,
};
use observe::{
    RepeatedMarker, SeedView, anchor_signature, observe_seed_tails, region_coverage_complete,
    relative_observation_span, repeated_markers, seed_views,
};
use std::collections::BTreeMap;

pub(super) struct AnchoredPayloadSearch {
    pub(super) candidates: Vec<LocatorCandidate>,
    pub(super) complete: bool,
    pub(super) work_limited: bool,
    pub(super) locator_limited: bool,
    pub(super) work_bytes: usize,
}

#[derive(Clone)]
struct CachedAnchorMarkers {
    markers: Vec<RepeatedMarker>,
    complete: bool,
    work_limited: bool,
    locator_limited: bool,
}

type AnchorSignature = (crate::protocol::Direction, Vec<(usize, usize)>);

struct AnchorScanner<'input, 'bytes> {
    samples: &'input [RelationalRecordSample<'bytes>],
    groups: &'input [SessionGroup],
    indexes: &'input [SelectorIndex],
    limits: RelationalTransformLimits,
    maximum_candidates: usize,
    marker_width: usize,
    observation_span: usize,
    requested_span: usize,
    job: Option<&'input Job>,
    result: AnchoredPayloadSearch,
    observations: BTreeMap<AnchorSignature, CachedAnchorMarkers>,
    observation_cache_bytes: usize,
    last_seed_progress_update: usize,
    last_locator_progress_update: usize,
    locator_attempts: usize,
}

/// Find bounded payload locators relative to repeated regions after fixed declared seeds
pub(super) fn anchored_payload_locators(
    samples: &[RelationalRecordSample<'_>],
    groups: &[SessionGroup],
    indexes: &[SelectorIndex],
    seed_locators: &[LocatorCandidate],
    limits: RelationalTransformLimits,
    maximum_candidates: usize,
    job: Option<&Job>,
) -> Result<AnchoredPayloadSearch, RelationalTransformError> {
    let maximum_width = ObservationLimits::default().max_region_width;
    let marker_width = limits.max_marker_bytes.min(maximum_width);
    let requested_span = relative_observation_span(limits, marker_width);
    let maximum_observation_span = ObservationLimits::default().max_message_bytes;
    let observation_span = requested_span.min(maximum_observation_span);
    let mut result = AnchoredPayloadSearch {
        candidates: Vec::new(),
        complete: limits.max_marker_bytes <= maximum_width,
        work_limited: false,
        locator_limited: limits.max_marker_bytes > maximum_width,
        work_bytes: 0,
    };
    result
        .candidates
        .try_reserve(maximum_candidates.min(seed_locators.len()))
        .map_err(|_| RelationalTransformError::AllocationFailed)?;
    if maximum_candidates == 0 && !seed_locators.is_empty() {
        result.complete = false;
        result.locator_limited = true;
        return Ok(result);
    }
    if marker_width == 0 || groups.is_empty() || observation_span == 0 {
        return Ok(result);
    }

    let mut scanner = AnchorScanner {
        samples,
        groups,
        indexes,
        limits,
        maximum_candidates,
        marker_width,
        observation_span,
        requested_span,
        job,
        result,
        observations: BTreeMap::new(),
        observation_cache_bytes: 0,
        last_seed_progress_update: 0,
        last_locator_progress_update: 0,
        locator_attempts: 0,
    };
    scanner.run(seed_locators)?;
    Ok(scanner.result)
}

impl AnchorScanner<'_, '_> {
    fn run(&mut self, seed_locators: &[LocatorCandidate]) -> Result<(), RelationalTransformError> {
        for (seed_index, seed_locator) in seed_locators.iter().enumerate() {
            self.report_seed_progress(seed_index)?;
            let Some(views) = seed_views(
                self.samples,
                self.groups,
                self.indexes,
                seed_locator,
                self.observation_span,
                self.requested_span,
            )?
            else {
                continue;
            };
            if views.iter().any(|view| view.omitted_tail_bytes) {
                self.result.complete = false;
                self.result.locator_limited = true;
            }
            let signature = anchor_signature(seed_locator.selector.direction, &views);
            let Some(cached) = self.cached_markers(&views, signature)? else {
                break;
            };
            if !cached.complete {
                self.result.complete = false;
            }
            self.result.work_limited |= cached.work_limited;
            self.result.locator_limited |= cached.locator_limited;
            let last_observed_offset = views
                .iter()
                .map(|view| view.bytes.len())
                .min()
                .unwrap_or_default()
                .saturating_sub(1)
                .min(self.limits.max_locator_offset);
            if !self.scan_markers(
                seed_index,
                seed_locator,
                &views,
                cached.markers,
                last_observed_offset,
            )? {
                break;
            }
        }
        Ok(())
    }

    fn report_seed_progress(&mut self, seed_index: usize) -> Result<(), RelationalTransformError> {
        let Some(job) = self.job else {
            return Ok(());
        };
        job.check_cancelled()
            .map_err(RelationalTransformError::from)?;
        if seed_index == 0 || seed_index.saturating_sub(self.last_seed_progress_update) >= 128 {
            match job.set_current(
                Phase::TransformDiscovery,
                format!("observing anchored seed boundaries: {seed_index}"),
            ) {
                Ok(()) | Err(crate::job::JobError::PhaseNotInProgress(_)) => {
                    self.last_seed_progress_update = seed_index;
                }
                Err(error) => return Err(RelationalTransformError::from(error)),
            }
        }
        Ok(())
    }

    fn cached_markers(
        &mut self,
        views: &[SeedView<'_>],
        signature: AnchorSignature,
    ) -> Result<Option<CachedAnchorMarkers>, RelationalTransformError> {
        if let Some(cached) = self.observations.get(&signature) {
            return Ok(Some(cached.clone()));
        }
        let Some(remaining_work) = self
            .limits
            .max_work_bytes
            .checked_sub(self.result.work_bytes)
        else {
            self.result.complete = false;
            self.result.work_limited = true;
            return Ok(None);
        };
        let input_bytes = views
            .iter()
            .try_fold(0_usize, |total, view| total.checked_add(view.bytes.len()));
        let Some(input_bytes) = input_bytes else {
            self.result.complete = false;
            self.result.work_limited = true;
            return Ok(None);
        };
        if input_bytes >= remaining_work {
            self.result.complete = false;
            self.result.work_limited = true;
            return Ok(None);
        }
        if let Some(job) = self.job {
            job.check_cancelled()
                .map_err(RelationalTransformError::from)?;
        }
        let (observation, requested_ranges_complete) = observe_seed_tails(
            views,
            self.limits,
            self.marker_width,
            remaining_work - input_bytes,
            self.job,
        )?;
        let pass_work = observation
            .coverage
            .input_bytes_seen
            .checked_add(observation.coverage.work_units)
            .ok_or(RelationalTransformError::InvalidPlan(
                "anchor observation work accounting overflowed",
            ))?;
        self.result.work_bytes = self.result.work_bytes.checked_add(pass_work).ok_or(
            RelationalTransformError::InvalidPlan("anchor observation work accounting overflowed"),
        )?;
        if self.result.work_bytes > self.limits.max_work_bytes {
            self.result.complete = false;
            self.result.work_limited = true;
            return Ok(None);
        }
        let observation_work_limited = observation.coverage.omitted_work_units > 0
            || observation.coverage.omitted_input_bytes > 0;
        let observation_locators_limited =
            !requested_ranges_complete || !region_coverage_complete(observation.coverage);
        self.result.work_limited |= observation_work_limited;
        self.result.locator_limited |= observation_locators_limited;
        self.record_observation_work(pass_work)?;

        let cached = CachedAnchorMarkers {
            markers: repeated_markers(&observation, views),
            complete: !observation_work_limited
                && !observation_locators_limited
                && views.iter().all(|view| !view.omitted_tail_bytes),
            work_limited: observation_work_limited,
            locator_limited: observation_locators_limited
                || views.iter().any(|view| view.omitted_tail_bytes),
        };
        self.retain_cached_markers(signature, &cached);
        Ok(Some(cached))
    }

    fn record_observation_work(&self, pass_work: usize) -> Result<(), RelationalTransformError> {
        let Some(job) = self.job else {
            return Ok(());
        };
        job.record_work(
            Phase::TransformDiscovery,
            Counter::Bytes,
            u64::try_from(pass_work).map_err(|_| {
                RelationalTransformError::InvalidPlan("anchor observation work counter overflowed")
            })?,
        )
        .map_err(RelationalTransformError::from)
    }

    fn retain_cached_markers(&mut self, signature: AnchorSignature, cached: &CachedAnchorMarkers) {
        let cache_cost = anchor_cache_cost(&signature, cached);
        if cache_cost
            <= ObservationLimits::default()
                .max_report_bytes
                .saturating_sub(self.observation_cache_bytes)
        {
            self.observation_cache_bytes = self.observation_cache_bytes.saturating_add(cache_cost);
            self.observations.insert(signature, cached.clone());
        }
    }

    fn scan_markers(
        &mut self,
        seed_index: usize,
        seed_locator: &LocatorCandidate,
        views: &[SeedView<'_>],
        markers: Vec<RepeatedMarker>,
        last_observed_offset: usize,
    ) -> Result<bool, RelationalTransformError> {
        let mut last_marker_progress = 0_usize;
        for (marker_index, marker) in markers.into_iter().enumerate() {
            let markers_examined = marker_index.saturating_add(1);
            self.report_marker_progress(markers_examined, &mut last_marker_progress)?;
            let Some(marker_end) = marker.range.start.checked_add(marker.bytes.len()) else {
                self.result.complete = false;
                continue;
            };
            if marker_end > last_observed_offset {
                continue;
            }
            if !self.scan_marker_values(
                seed_index,
                seed_locator,
                views,
                &marker,
                marker_end,
                last_observed_offset,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn report_marker_progress(
        &self,
        markers_examined: usize,
        last_marker_progress: &mut usize,
    ) -> Result<(), RelationalTransformError> {
        let Some(job) = self.job else {
            return Ok(());
        };
        job.check_cancelled()
            .map_err(RelationalTransformError::from)?;
        if markers_examined == 1 || markers_examined.saturating_sub(*last_marker_progress) >= 128 {
            match job.set_current(
                Phase::TransformDiscovery,
                format!("checking anchored marker ranges: {markers_examined}"),
            ) {
                Ok(()) | Err(crate::job::JobError::PhaseNotInProgress(_)) => {
                    *last_marker_progress = markers_examined;
                }
                Err(error) => return Err(RelationalTransformError::from(error)),
            }
        }
        Ok(())
    }

    fn scan_marker_values(
        &mut self,
        seed_index: usize,
        seed_locator: &LocatorCandidate,
        views: &[SeedView<'_>],
        marker: &RepeatedMarker,
        marker_end: usize,
        last_value_offset: usize,
    ) -> Result<bool, RelationalTransformError> {
        for value_offset in marker_end..=last_value_offset {
            if self.locator_attempts == self.maximum_candidates {
                self.result.complete = false;
                self.result.locator_limited = true;
                return Ok(false);
            }
            self.locator_attempts = self.locator_attempts.checked_add(1).ok_or(
                RelationalTransformError::InvalidPlan("anchored locator attempt count overflowed"),
            )?;
            self.report_locator_progress()?;
            if views.iter().all(|view| {
                view.seed_end
                    .checked_add(value_offset)
                    .is_some_and(|absolute_offset| {
                        absolute_offset <= self.limits.max_locator_offset
                    })
            }) {
                // The seed selector already identifies this sample, so the absolute
                // payload domain can express the same byte start without an anchor
                continue;
            }
            let locator = RelationalByteRangeLocator {
                coordinate_basis: RelationalCoordinateBasis::SeedRangeEndV1,
                direction: seed_locator.selector.direction,
                marker_offset: marker.range.start,
                marker: marker.bytes.clone(),
                value_offset,
                value_length: None,
                declared_length: None,
            };
            self.result
                .candidates
                .push(LocatorCandidate::anchored_payload(
                    seed_index,
                    seed_locator.selector.clone(),
                    locator,
                ));
        }
        Ok(true)
    }

    fn report_locator_progress(&mut self) -> Result<(), RelationalTransformError> {
        let Some(job) = self.job else {
            return Ok(());
        };
        job.check_cancelled()
            .map_err(RelationalTransformError::from)?;
        if self.locator_attempts == 1
            || self
                .locator_attempts
                .saturating_sub(self.last_locator_progress_update)
                >= 128
        {
            match job.set_current(
                Phase::TransformDiscovery,
                format!(
                    "checking anchored payload offsets: {}",
                    self.locator_attempts
                ),
            ) {
                Ok(()) | Err(crate::job::JobError::PhaseNotInProgress(_)) => {
                    self.last_locator_progress_update = self.locator_attempts;
                }
                Err(error) => return Err(RelationalTransformError::from(error)),
            }
        }
        Ok(())
    }
}

fn anchor_cache_cost(
    signature: &(crate::protocol::Direction, Vec<(usize, usize)>),
    cached: &CachedAnchorMarkers,
) -> usize {
    std::mem::size_of_val(signature)
        .saturating_add(
            signature
                .1
                .len()
                .saturating_mul(std::mem::size_of::<(usize, usize)>()),
        )
        .saturating_add(std::mem::size_of_val(cached))
        .saturating_add(cached.markers.iter().fold(0_usize, |total, marker| {
            total
                .saturating_add(std::mem::size_of_val(marker))
                .saturating_add(marker.bytes.len())
        }))
}
