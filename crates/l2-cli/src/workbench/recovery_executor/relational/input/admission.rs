use super::collect::{
    CollectedRawSamples, collect_raw_samples, group_by_peer, stored_frame_samples,
    uncovered_source_frames, update_raw_coverage,
};
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError,
    framing_discovery::FramingDiscoveryPlan,
    peer_cohort::PeerCohort,
    record_discovery::{RecordCohortKey, RecordCohortOrigin, RecordFrameInput},
    relational::{
        RAW_RUN_FRAMING_RULE, RawRelationalRunInput, RelationalCohortKey, RelationalLane,
        SampleCohort, StoredSample, append_framed_samples, history::RelationalReplayHistories,
        operational, try_clone_string,
    },
};
use l2_workbench::{protocol::Direction, recovery::RecoveryError};

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn collect_relational_raw_runs(
        &mut self,
        source_id: &str,
        scope_json: &str,
        direction: Direction,
        runs: &[RawRelationalRunInput],
        plan: &FramingDiscoveryPlan,
    ) -> Result<(), RecoveryExecutionError> {
        // A reused transport tuple may contain episodes with different observed roles
        let groups = group_by_peer(
            self.case,
            runs.iter().map(|run| (run.episode_node_id, run)),
            direction,
        )?;
        for (peer, runs) in groups {
            self.collect_raw_cohort(source_id, scope_json, &peer, &runs, plan)?;
        }
        Ok(())
    }

    pub(super) fn collect_raw_cohort(
        &mut self,
        source_id: &str,
        scope_json: &str,
        peer: &PeerCohort,
        runs: &[&RawRelationalRunInput],
        plan: &FramingDiscoveryPlan,
    ) -> Result<(), RecoveryExecutionError> {
        let key = RelationalCohortKey {
            source_id: source_id.to_owned(),
            scope_json: scope_json.to_owned(),
            endpoints_json: peer.endpoints_json.clone(),
            direction: peer.direction,
            framing_rule_json: RAW_RUN_FRAMING_RULE.to_owned(),
            schema_json: "{\"input\":\"raw_directional_byte_run\"}".to_owned(),
        };
        let CollectedRawSamples {
            incoming,
            incomplete_sessions,
            omitted_runs,
        } = collect_raw_samples(self.case, &key, runs, plan.native_http_coverage_by_run())?;
        if incoming.is_empty() && incomplete_sessions.is_empty() && omitted_runs == 0 {
            return Ok(());
        }
        let source_eligibility_omissions = plan.source_eligibility_omissions(source_id);
        self.admit_cohort_samples(key, &incoming, runs.len(), |cohort| {
            update_raw_coverage(
                cohort,
                source_eligibility_omissions,
                &incomplete_sessions,
                omitted_runs,
            )
        })
    }

    fn admit_cohort_samples(
        &mut self,
        key: RelationalCohortKey,
        incoming: &[StoredSample],
        visited_count: usize,
        mut update_coverage: impl FnMut(&mut SampleCohort) -> Result<(), RecoveryExecutionError>,
    ) -> Result<(), RecoveryExecutionError> {
        let normal_limits = self.policy.relational_transform_plan.limits;
        let incremental_limits = self
            .policy
            .relational_incremental_plan
            .as_ref()
            .map(|plan| plan.limits);
        let incremental_key = self.reserve_incremental_metadata(&key, incoming, visited_count);
        if let Some(index) =
            self.relational_cohort_index(key, visited_count, RelationalLane::Normal)?
        {
            let cohort = self
                .relational_samples
                .cohorts
                .get_mut(index)
                .ok_or(RecoveryError::InvariantFailure)?;
            update_coverage(cohort)?;
            append_framed_samples(
                self.case,
                cohort,
                incoming,
                normal_limits,
                RelationalLane::Normal,
            )?;
        }
        if let (Some(key), Some(limits)) = (incremental_key, incremental_limits)
            && let Some(index) = self.incremental_cohort_index(key, visited_count)?
        {
            let cohort = self
                .relational_samples
                .incremental_cohorts
                .get_mut(index)
                .ok_or(RecoveryError::InvariantFailure)?;
            let result = update_coverage(cohort).and_then(|()| {
                append_framed_samples(
                    self.case,
                    cohort,
                    incoming,
                    limits,
                    RelationalLane::Incremental,
                )
            });
            self.handle_incremental_allocation(result)?;
        }
        Ok(())
    }

    fn reserve_incremental_metadata(
        &mut self,
        key: &RelationalCohortKey,
        incoming: &[StoredSample],
        visited_count: usize,
    ) -> Option<RelationalCohortKey> {
        let limit = self
            .policy
            .relational_incremental_plan
            .as_ref()?
            .limits
            .max_total_bytes;
        if self.relational_samples.incremental_metadata_stop.is_some() {
            return None;
        }
        let retained = self
            .relational_samples
            .incremental_cohorts
            .iter()
            .find(|cohort| cohort.key.as_ref() == Some(key));
        let Some(requested) = incremental_metadata_bound(key, incoming, retained, visited_count)
        else {
            self.stop_incremental_metadata("incremental_metadata_limit");
            return None;
        };
        let Some(total) = self
            .relational_samples
            .incremental_metadata_used
            .checked_add(requested)
        else {
            self.stop_incremental_metadata("incremental_metadata_limit");
            return None;
        };
        if total > limit {
            self.stop_incremental_metadata("incremental_metadata_limit");
            return None;
        }
        // Charge the whole batch before any extra cohort or sample allocation
        self.relational_samples.incremental_metadata_used = total;
        try_clone_cohort_key(key).map_or_else(
            |_| {
                self.stop_incremental_metadata("incremental_metadata_allocation_failed");
                None
            },
            Some,
        )
    }

    fn stop_incremental_metadata(&mut self, reason: &'static str) {
        // Discard every pending view: later omitted records could otherwise leave a partial session
        self.relational_samples.incremental_cohorts = Vec::new();
        self.relational_samples.histories = RelationalReplayHistories::default();
        self.relational_samples.incremental_metadata_stop = Some(reason.into());
    }

    fn incremental_cohort_index(
        &mut self,
        key: RelationalCohortKey,
        incoming_count: usize,
    ) -> Result<Option<usize>, RecoveryExecutionError> {
        match self.relational_cohort_index(key, incoming_count, RelationalLane::Incremental) {
            Ok(index) => Ok(index),
            Err(error) if incremental_allocation_failed(&error) => {
                self.stop_incremental_metadata("incremental_metadata_allocation_failed");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn handle_incremental_allocation(
        &mut self,
        result: Result<(), RecoveryExecutionError>,
    ) -> Result<(), RecoveryExecutionError> {
        match result {
            Ok(()) => Ok(()),
            Err(error) if incremental_allocation_failed(&error) => {
                self.stop_incremental_metadata("incremental_metadata_allocation_failed");
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn relational_cohort_index(
        &mut self,
        key: RelationalCohortKey,
        incoming_count: usize,
        lane: RelationalLane,
    ) -> Result<Option<usize>, RecoveryExecutionError> {
        let limits = match lane {
            RelationalLane::Normal => self.policy.relational_transform_plan.limits,
            RelationalLane::Incremental => match &self.policy.relational_incremental_plan {
                Some(plan) => plan.limits,
                None => return Ok(None),
            },
        };
        if let Some(index) = self
            .relational_samples
            .cohorts(lane)
            .iter()
            .position(|cohort| cohort.key.as_ref() == Some(&key))
        {
            return Ok(Some(index));
        }
        if self.relational_samples.cohorts(lane).len() >= limits.max_cohorts {
            self.relational_session_omission(
                &key.source_id,
                0,
                incoming_count,
                false,
                "cohort_limit",
                limits,
            )?;
            return Ok(None);
        }
        self.relational_samples
            .cohorts_mut(lane)
            .try_reserve(1)
            .map_err(|source| operational("relational cohort allocation failed", source))?;
        let cohorts = self.relational_samples.cohorts_mut(lane);
        let index = cohorts.len();
        cohorts.push(SampleCohort::new(key));
        Ok(Some(index))
    }

    pub(in crate::workbench::recovery_executor) fn collect_relational_frame_samples(
        &mut self,
        frame_key: &RecordCohortKey,
        frames: &[RecordFrameInput],
        source_coverage_complete: bool,
        source_eligibility_omissions: usize,
    ) -> Result<(), RecoveryExecutionError> {
        if matches!(&frame_key.origin, RecordCohortOrigin::Relational { .. }) || frames.is_empty() {
            return Ok(());
        }
        let groups = group_by_peer(
            self.case,
            frames.iter().map(|frame| (frame.episode_node_id, frame)),
            frame_key.direction,
        )?;
        for (peer, frames) in groups {
            self.collect_frame_cohort(
                frame_key,
                &peer,
                &frames,
                source_coverage_complete,
                source_eligibility_omissions,
            )?;
        }
        Ok(())
    }

    fn collect_frame_cohort(
        &mut self,
        frame_key: &RecordCohortKey,
        peer: &PeerCohort,
        frames: &[&RecordFrameInput],
        source_coverage_complete: bool,
        source_eligibility_omissions: usize,
    ) -> Result<(), RecoveryExecutionError> {
        let eligible_frames = uncovered_source_frames(
            self.case,
            &frame_key.origin,
            frames,
            self.policy.framing_discovery_plan.as_deref(),
        )?;
        if eligible_frames.is_empty() {
            return Ok(());
        }

        let schema_json = match &frame_key.origin {
            RecordCohortOrigin::TcpMaterialized => {
                "{\"input\":\"source_framed_message\"}".to_owned()
            }
            RecordCohortOrigin::Transformed { ancestry_id } => serde_json::json!({
                "input":"transformed_stream",
                "ancestry_id":ancestry_id,
            })
            .to_string(),
            RecordCohortOrigin::Relational { .. } => return Ok(()),
        };
        let key = RelationalCohortKey {
            source_id: frame_key.source_id.clone(),
            scope_json: frame_key.scope_json.clone(),
            endpoints_json: peer.endpoints_json.clone(),
            direction: peer.direction,
            framing_rule_json: frame_key.framing_rule_json.clone(),
            schema_json,
        };
        let incoming = stored_frame_samples(self.case, frame_key, peer, &eligible_frames)?;
        self.admit_cohort_samples(key, &incoming, eligible_frames.len(), |cohort| {
            cohort.input_coverage_complete &= source_coverage_complete;
            cohort.source_eligibility_omissions = cohort
                .source_eligibility_omissions
                .max(source_eligibility_omissions);
            Ok(())
        })
    }
}

// Account linearly for new cohorts and incoming batches without quadratic re-charging
pub(super) fn incremental_metadata_bound(
    key: &RelationalCohortKey,
    samples: &[StoredSample],
    retained: Option<&SampleCohort>,
    visited_count: usize,
) -> Option<usize> {
    const COHORT_COPIES: usize = 8;
    const SAMPLE_COPIES: usize = 22;
    const INDEX_BYTES_PER_ITEM: usize = 512;
    const COHORT_OVERHEAD: usize = 4_096;
    let mut total = visited_count.checked_mul(INDEX_BYTES_PER_ITEM)?;
    if retained.is_none() {
        let key_bytes = key
            .source_id
            .capacity()
            .checked_add(key.scope_json.capacity())?
            .checked_add(key.endpoints_json.capacity())?
            .checked_add(key.framing_rule_json.capacity())?
            .checked_add(key.schema_json.capacity())?
            .checked_add(std::mem::size_of::<SampleCohort>())?;
        total = total
            .checked_add(key_bytes.checked_mul(COHORT_COPIES)?)?
            .checked_add(COHORT_OVERHEAD)?;
    }
    for sample in samples {
        let bytes = std::mem::size_of::<StoredSample>()
            .checked_add(sample.context.source.capacity())?
            .checked_add(sample.context.scope.capacity())?
            .checked_mul(SAMPLE_COPIES)?
            .checked_add(INDEX_BYTES_PER_ITEM)?;
        total = total.checked_add(bytes)?;
    }
    Some(total)
}

fn try_clone_cohort_key(
    key: &RelationalCohortKey,
) -> Result<RelationalCohortKey, std::collections::TryReserveError> {
    Ok(RelationalCohortKey {
        source_id: try_clone_string(&key.source_id)?,
        scope_json: try_clone_string(&key.scope_json)?,
        endpoints_json: try_clone_string(&key.endpoints_json)?,
        direction: key.direction,
        framing_rule_json: try_clone_string(&key.framing_rule_json)?,
        schema_json: try_clone_string(&key.schema_json)?,
    })
}

pub(super) fn incremental_allocation_failed(error: &RecoveryExecutionError) -> bool {
    let mut cause = std::error::Error::source(error);
    while let Some(error) = cause {
        if error.is::<std::collections::TryReserveError>() {
            return true;
        }
        cause = error.source();
    }
    false
}
