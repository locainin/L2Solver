//! Retain receipt boundaries and order without copying each decoded observation

use super::*;
use crate::workbench::recovery_executor::{
    RecoveryCandidateId, derived_discovery::DerivedDiscovery,
};

const COUNT: usize = 257;

fn fixture(
    executor: &mut Executor<'_>,
) -> TestResult<(u64, u64, RecoveryCandidateId, FramingKind)> {
    let case = &mut *executor.case;
    let source = capture_with_size(case, "compact-training", 65536)?;
    let bytes = [0x91, 0xff].repeat(COUNT);
    let run = add_tcp_context(case, &source, 1, &base64_encode(&bytes), &bytes, &[])?;
    let outputs = decode(executor, &[run.run])?;
    let [input] = outputs.as_slice() else {
        return Err("expected one decoder generation".into());
    };
    let rule = FramingKind::Delimiter { byte: 0xff };
    let receipt = executor.case.add_node(
        "custom_protocol_framing_receipt",
        None,
        Vec::new(),
        json!({"input_node":input, "framing_rule":rule,"frame_count":COUNT}),
    )?;
    let task = RecoveryTask::MaterializeFraming(rule.clone());
    let enqueued = executor
        .coordinator
        .enqueue(executor.case, *input, task.clone())?;
    executor.record_enqueue(enqueued, &task, &[*input])?;
    let parent = executor
        .coordinator
        .peek_next_id()
        .ok_or("missing materialization")?;
    Ok((*input, receipt, parent, rule))
}

fn frame(case: &mut Case, input: u64, ordinal: usize, screened: bool) -> TestResult<u64> {
    Ok(case.add_bytes_node(
        "custom_protocol_frame",
        &[0x91, 0xff],
        Vec::new(),
        json!({"input_node":input, "frame_index":ordinal,
            "framing_schema_version":2,"stream_start":ordinal*2, "stream_end":ordinal*2+2, "content_negative":screened}),
    )?)
}

#[test]
fn compact_pending_records_keep_disjoint_ranges() -> TestResult {
    let mut case = Case::new();
    let plan = RecoveryPlan {
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let mut executor = test_support::build_executor(&mut case, &plan, &merged_context_policy())?;
    let (input, receipt, parent, rule) = fixture(&mut executor)?;
    let mut frames = Vec::new();
    for index in 0..COUNT {
        if index == 57 {
            executor
                .case
                .add_node("other_observation", None, Vec::new(), json!({}))?;
        }
        frames.push(frame(executor.case, input, index, true)?);
    }
    // Registration can cross scheduler page boundaries without changing ordering
    for page in frames.chunks(8) {
        executor.register_derived_frames(parent, input, receipt, page, &rule)?;
    }
    let bytes = serde_json::to_vec(&executor.derived_discovery)?;
    let saved: Value = serde_json::from_slice(&bytes)?;
    let rows = saved
        .pointer("/pending_records/0/1")
        .and_then(Value::as_array)
        .ok_or("no pending records")?;
    assert_eq!(rows.len(), 2);
    assert!(serde_json::to_vec(rows)?.len() < 384);
    let mut restored: DerivedDiscovery = serde_json::from_slice(&bytes)?;
    let cohorts = restored.take_record_cohorts();
    assert_eq!(cohorts.len(), 1);
    let spans = cohorts
        .into_values()
        .next()
        .ok_or("empty pending records")?;
    let expanded = restored.record_inputs(executor.case, &spans)?;
    assert_eq!(
        expanded
            .iter()
            .map(|entry| entry.node_id)
            .collect::<Vec<_>>(),
        frames
    );
    for (ordinal, item) in expanded.iter().enumerate() {
        assert_eq!(item.frame_index, ordinal);
        assert_eq!(item.stream_range.start, ordinal * 2);
        assert_eq!(item.receipt_node_id, receipt);
        assert_eq!(item.stream_offset, item.stream_range.start);
    }
    check_legacy(executor.case, saved, parent, &expanded)?;
    Ok(())
}

fn check_legacy(
    case: &Case,
    mut wire: Value,
    parent: RecoveryCandidateId,
    expanded: &[crate::workbench::recovery_executor::record_discovery::RecordFrameInput],
) -> TestResult {
    let pending = wire
        .pointer_mut("/pending_records/0/1")
        .ok_or("saved cohort")?;
    *pending = Value::Array(expanded.iter().map(|item| json!([parent, item])).collect());
    let mut restored: DerivedDiscovery = serde_json::from_value(wire.clone())?;
    let spans = restored
        .take_record_cohorts()
        .into_values()
        .next()
        .ok_or("missing saved cohort")?;
    assert_eq!(
        serde_json::to_value(restored.record_inputs(case, &spans)?)?,
        serde_json::to_value(expanded)?
    );
    *wire
        .pointer_mut("/pending_records/0/1/0/1/node_id")
        .ok_or("saved node")? = json!(u64::MAX);
    let mut malformed: DerivedDiscovery = serde_json::from_value(wire)?;
    let corrupted = malformed
        .take_record_cohorts()
        .into_values()
        .next()
        .ok_or("missing span")?;
    assert!(malformed.record_inputs(case, &corrupted).is_err());
    Ok(())
}

#[test]
fn consecutive_context_limits_share_one_counted_omission() -> TestResult {
    let mut case = Case::new();
    let plan = RecoveryPlan {
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let policy = merged_context_policy();
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let (input, receipt, parent, rule) = fixture(&mut executor)?;
    executor.policy.resources.max_context_aliases = 2;
    for ordinal in 0..COUNT {
        let id = frame(executor.case, input, ordinal, false)?;
        executor.register_derived_frames(parent, input, receipt, &[id], &rule)?;
    }
    let observations = executor
        .omissions
        .iter()
        .filter_map(|item| match item {
            RecoveryOmission::FramingDiscoveryInputs {
                omitted_runs,
                reason_counts,
                ..
            } => Some((
                *omitted_runs,
                reason_counts.get("derived_context_limit").copied(),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(observations, [(COUNT, Some(COUNT))]);
    Ok(())
}

#[test]
fn interleaved_record_slots_survive_rebuild() -> TestResult {
    use crate::workbench::recovery_executor::frame_queue::RecordInterval;

    let case = Case::new();
    let mut state = DerivedDiscovery::default();
    let mut observations = Vec::new();
    for n in 0..128_u64 {
        let receipt = n + 1;
        let interval = RecordInterval {
            input_node: 1,
            receipt_node: receipt,
            first_frame: 1,
            end_frame: 4,
            promoted: 0,
        };
        let pos = observations.len();
        observations.push(interval.omission(&case, false));
        assert_eq!(state.record_slot(&observations, receipt)?, Some(pos));
        *observations.get_mut(pos).ok_or("missing interval")? = interval.omission(&case, true);
        observations.push(RecoveryOmission::FramingMappingRejected {
            input_node: receipt,
        });
    }
    let checkpoint = serde_json::to_vec(&state)?;
    assert_eq!(
        checkpoint,
        serde_json::to_vec(&DerivedDiscovery::default())?
    );
    let mut restored: DerivedDiscovery = serde_json::from_slice(&checkpoint)?;
    for receipt in (1..=128_u64).rev() {
        assert_eq!(
            restored.record_slot(&observations, receipt)?,
            Some(usize::try_from(receipt - 1)? * 2)
        );
    }
    assert!(restored.record_slot(&observations, 129)?.is_none());
    Ok(())
}
