use crate::workbench::recovery_executor::{
    RecoveryExecutionError, RecoveryStage,
    case_input::{self, add_work, vec_with_exact},
    framing_discovery::{
        FramingDiscoveryPlan, NativeHttpCoverage, range_covered_by_native_messages,
    },
    peer_cohort::{self, PeerCohort},
    record_discovery::{RecordCohortKey, RecordCohortOrigin, RecordFrameInput},
    relational::{
        RawRelationalRunInput, RelationalCohortKey, SampleCohort, StoredSample, operational,
    },
};
use l2_workbench::{
    evidence::{Blob, Case},
    protocol::{ByteRange as StreamRange, Direction, MessageContext},
    recovery::RecoveryError,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) fn update_raw_coverage(
    cohort: &mut SampleCohort,
    source_eligibility_omissions: usize,
    incomplete_sessions: &BTreeSet<u64>,
    omitted_runs: usize,
) -> Result<(), RecoveryExecutionError> {
    cohort.input_coverage_complete &=
        source_eligibility_omissions == 0 && incomplete_sessions.is_empty();
    cohort.source_eligibility_omissions = cohort
        .source_eligibility_omissions
        .max(source_eligibility_omissions);
    cohort.omitted_samples = add_work(
        cohort.omitted_samples,
        omitted_runs,
        "relational raw-run omission overflowed",
    )?;
    cohort
        .incomplete_sessions
        .try_reserve(incomplete_sessions.len())
        .map_err(|source| operational("relational session omission allocation failed", source))?;
    for &session_id in incomplete_sessions {
        if cohort.incomplete_sessions.insert(session_id) {
            cohort.omitted_sessions = add_work(
                cohort.omitted_sessions,
                1,
                "relational raw-session omission overflowed",
            )?;
            let mut prior_samples = 0_usize;
            for sample in &cohort.samples {
                if sample.context.session == session_id {
                    cohort.omitted_sample_ids.try_reserve(1).map_err(|source| {
                        operational("relational omitted sample index allocation failed", source)
                    })?;
                    if cohort.omitted_sample_ids.insert(sample.node_id) {
                        prior_samples =
                            add_work(prior_samples, 1, "relational raw-run omission overflowed")?;
                    }
                }
            }
            cohort.omitted_samples = add_work(
                cohort.omitted_samples,
                prior_samples,
                "relational raw-run omission overflowed",
            )?;
        }
    }
    Ok(())
}

pub(super) fn uncovered_source_frames<'a>(
    case: &Case,
    origin: &RecordCohortOrigin,
    frames: &[&'a RecordFrameInput],
    native_http_plan: Option<&FramingDiscoveryPlan>,
) -> Result<Vec<&'a RecordFrameInput>, RecoveryExecutionError> {
    let mut eligible = vec_with_exact(
        frames.len(),
        RecoveryStage::TransformDiscovery,
        "relational frame admission allocation failed",
    )?;
    for frame in frames {
        let covered = matches!(origin, RecordCohortOrigin::TcpMaterialized)
            && native_http_covered_frame(case, frame, native_http_plan).is_some();
        if !covered {
            eligible.push(*frame);
        }
    }
    Ok(eligible)
}

pub(super) fn stored_frame_samples(
    case: &Case,
    frame_key: &RecordCohortKey,
    peer: &PeerCohort,
    frames: &[&RecordFrameInput],
) -> Result<Vec<StoredSample>, RecoveryExecutionError> {
    let mut incoming = vec_with_exact(
        frames.len(),
        RecoveryStage::TransformDiscovery,
        "relational framed input allocation failed",
    )?;
    for frame in frames {
        let _ = verified_node_blob(case, frame.node_id)?;
        incoming.push(StoredSample {
            node_id: frame.node_id,
            context: MessageContext {
                source: frame_key.source_id.clone(),
                scope: frame_key.scope_json.clone(),
                session: frame.session_node_id,
                direction: peer.direction,
            },
            session_order: frame.session_id,
            direction_node_id: frame.direction_node_id,
            episode_node_id: frame.episode_node_id,
            stream_offset: frame.stream_offset,
        });
    }
    incoming.sort_by_key(|sample| {
        (
            sample.session_order,
            sample.context.session,
            sample.stream_offset,
            sample.context.direction,
            sample.node_id,
        )
    });
    Ok(incoming)
}

fn verified_node_blob(case: &Case, node_id: u64) -> Result<&Blob, RecoveryExecutionError> {
    if case.node(node_id).is_none() {
        return Err(RecoveryError::UnknownEvidenceNode { node_id }.into());
    }
    case_input::node_blob(case, node_id).ok_or_else(|| RecoveryError::InvariantFailure.into())
}

pub(super) fn group_by_peer<'a, T: 'a>(
    case: &Case,
    inputs: impl Iterator<Item = (u64, &'a T)>,
    direction: Direction,
) -> Result<BTreeMap<PeerCohort, Vec<&'a T>>, RecoveryExecutionError> {
    let mut groups = BTreeMap::<PeerCohort, Vec<&T>>::new();
    for (episode_node_id, input) in inputs {
        let episode = case
            .node(episode_node_id)
            .ok_or(RecoveryError::UnknownEvidenceNode {
                node_id: episode_node_id,
            })?;
        groups
            .entry(peer_cohort::for_episode(episode, direction)?)
            .or_default()
            .push(input);
    }
    Ok(groups)
}

pub(super) struct CollectedRawSamples {
    pub(super) incoming: Vec<StoredSample>,
    pub(super) incomplete_sessions: BTreeSet<u64>,
    pub(super) omitted_runs: usize,
}

pub(super) fn collect_raw_samples(
    case: &Case,
    key: &RelationalCohortKey,
    runs: &[&RawRelationalRunInput],
    coverage_by_run: &HashMap<u64, NativeHttpCoverage>,
) -> Result<CollectedRawSamples, RecoveryExecutionError> {
    let mut by_session = BTreeMap::<u64, Vec<&RawRelationalRunInput>>::new();
    for run in runs {
        by_session.entry(run.episode_node_id).or_default().push(run);
    }
    let mut incoming = vec_with_exact(
        runs.len(),
        RecoveryStage::TransformDiscovery,
        "relational raw-run allocation failed",
    )?;
    let mut incomplete_sessions = BTreeSet::new();
    let mut omitted_runs = 0_usize;
    for (session, session_runs) in by_session {
        let Some(run) = session_runs.first().copied() else {
            continue;
        };
        // A whole-stream transform cannot silently bridge missing bytes or an unknown reset
        if session_runs.len() != 1 || !run.start_known {
            incomplete_sessions.insert(session);
            omitted_runs = add_work(
                omitted_runs,
                session_runs.len(),
                "relational raw-run omission overflowed",
            )?;
            continue;
        }
        let blob = verified_node_blob(case, run.node_id)?;
        let full_run = StreamRange {
            start: 0,
            end: blob.bytes.len(),
        };
        if coverage_by_run.get(&run.node_id).is_some_and(|coverage| {
            range_covered_by_native_messages(full_run, &coverage.message_ranges)
        }) {
            continue;
        }
        incoming.push(StoredSample {
            node_id: run.node_id,
            context: MessageContext {
                source: key.source_id.clone(),
                scope: key.scope_json.clone(),
                session,
                direction: key.direction,
            },
            session_order: run.session_order,
            direction_node_id: run.direction_node_id,
            episode_node_id: run.episode_node_id,
            stream_offset: run.stream_offset,
        });
    }
    incoming.sort_by_key(|sample| {
        (
            sample.session_order,
            sample.context.session,
            sample.stream_offset,
            sample.node_id,
        )
    });

    Ok(CollectedRawSamples {
        incoming,
        incomplete_sessions,
        omitted_runs,
    })
}

fn native_http_covered_frame(
    case: &Case,
    frame: &RecordFrameInput,
    plan: Option<&FramingDiscoveryPlan>,
) -> Option<u64> {
    let input_node_id = case
        .node(frame.node_id)?
        .details
        .get("input_node")?
        .as_u64()?;
    let message_ranges = plan?.native_http_message_ranges(input_node_id)?;
    range_covered_by_native_messages(frame.stream_range, message_ranges).then_some(input_node_id)
}

#[cfg(test)]
mod regression_tests {
    use super::super::admission::incremental_metadata_bound;
    use super::*;
    use crate::workbench::recovery_executor::relational::RAW_RUN_FRAMING_RULE;
    use std::error::Error;

    fn key() -> RelationalCohortKey {
        RelationalCohortKey {
            source_id: "source".into(),
            scope_json: "scope".into(),
            endpoints_json: "{}".into(),
            direction: Direction::FirstToSecond,
            framing_rule_json: RAW_RUN_FRAMING_RULE.into(),
            schema_json: "{}".into(),
        }
    }

    fn sample(node_id: u64, session: u64) -> StoredSample {
        StoredSample {
            node_id,
            context: MessageContext {
                source: "source".into(),
                scope: "scope".into(),
                session,
                direction: Direction::FirstToSecond,
            },
            session_order: session,
            direction_node_id: session,
            episode_node_id: session,
            stream_offset: 0,
        }
    }

    #[test]
    fn repeated_incomplete_session_is_counted_once_with_its_prior_samples()
    -> Result<(), Box<dyn Error>> {
        let mut cohort = SampleCohort::new(key());
        cohort.samples.push(sample(10, 5));
        cohort.samples.push(sample(11, 6));
        let incomplete = BTreeSet::from([5]);
        update_raw_coverage(&mut cohort, 0, &incomplete, 1)?;
        update_raw_coverage(&mut cohort, 0, &incomplete, 1)?;
        assert_eq!(cohort.omitted_sessions, 1);
        // Two omitted runs plus the one admitted sample from the newly incomplete session
        assert_eq!(cohort.omitted_samples, 3);
        assert!(cohort.omitted_sample_ids.contains(&10));
        assert_eq!(
            cohort
                .active_samples()
                .map(|sample| sample.node_id)
                .collect::<Vec<_>>(),
            vec![11]
        );
        Ok(())
    }

    #[test]
    fn incremental_bound_does_not_recharge_retained_samples() -> Result<(), Box<dyn Error>> {
        let key = key();
        let mut retained = SampleCohort::new(key.clone());
        retained.samples = (0..64).map(|node| sample(node, node)).collect();
        let incoming = [sample(100, 100)];
        let first = incremental_metadata_bound(&key, &incoming, None, 1).ok_or("overflow")?;
        let growth =
            incremental_metadata_bound(&key, &incoming, Some(&retained), 1).ok_or("overflow")?;
        // A growing cohort is charged only for the new batch, never again for its retained samples
        assert!(growth < first);
        let empty = incremental_metadata_bound(&key, &[], Some(&retained), 0).ok_or("overflow")?;
        assert_eq!(empty, 0);
        Ok(())
    }
}
