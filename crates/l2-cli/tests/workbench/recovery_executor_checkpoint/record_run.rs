//! A selected family straddles page boundaries and must survive reordering and restart

use super::{
    Case, Error, RecoveryPlan, SchedulerCursor, checkpoint, normal_policy, step, test_support,
};
use crate::workbench::recovery_executor::execution_state::SchedulerPhase;
use l2_workbench::recovery::RecoveryTask;
use serde_json::{Value, json};

const FRAMES: usize = 8195;
const LIMIT: usize = 4 * 1024 * 1024;
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn fixture() -> Result<(Case, u64, Vec<u8>)> {
    let mut source = Vec::new();
    let mut expected = Vec::new();
    for index in 0..FRAMES {
        // A second family never contributes bytes. The malformed record is near
        // the beginning of the last page, before more valid selected records
        let selected = index % 4 != 0;
        let length = if index == 8193 { 2 } else { 1 };
        let payload = u8::try_from(index % 251)?;
        let seq = u8::try_from((FRAMES - index) % 253)?;
        source.extend_from_slice(&[u8::from(selected), seq, length, payload]);
        if selected && length == 1 {
            expected.push((seq, payload));
        }
    }
    // A short tail can never supply the missing byte of a sibling
    source.push(3);
    expected.sort_by_key(|&(seq, _)| seq);
    let mut case = Case::new();
    let input = case.add_bytes_node("tcp_byte_run", &source, vec![], json!({}))?;
    let blob = case
        .node(input)
        .and_then(|n| n.blob.clone())
        .ok_or("blob")?;
    let receipt = case.add_node(
        "custom_protocol_framing_receipt",
        None,
        vec![],
        json!({
            "input_node":input,"frame_width":4,"frame_count":FRAMES,"input_length":source.len(),
            "status":"incomplete_tail","trailing":{"start":source.len()-1,"end":source.len()}
        }),
    )?;
    let run = case.add_node(
        "record_application_run",
        Some(&blob),
        vec![],
        json!({
            "input_node":input,"receipt_node":receipt,"frame_width":4,"frame_count":FRAMES,
            "selected":expected.len()+1,"selector":[{"start":0,"end":1},[1]]
        }),
    )?;
    Ok((
        case,
        run,
        expected.into_iter().map(|(_, byte)| byte).collect(),
    ))
}

#[test]
fn record_pages_resume_without_reordering_or_double_charges() -> Result {
    let (mut case, run, expected) = fixture()?;
    let plan = RecoveryPlan::default();
    let mut policy = normal_policy(&case)?;
    // A receipt containing a copy of the schema per frame would exceed this budget
    policy.record_limits.max_report_bytes = 3 * 1024 * 1024;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let task = RecoveryTask::AssembleRecords(test_support::test_schema());
    let enqueue = executor
        .coordinator
        .enqueue(executor.case, run, task.clone())?;
    executor.record_enqueue(enqueue, &task, &[run])?;
    let mut cursor = SchedulerCursor::default();
    cursor.phase = SchedulerPhase::Running;
    assert!(step(&mut executor, &mut cursor)?);
    let mut state = Vec::new();
    checkpoint::write(&executor, &cursor, &mut state, LIMIT)?;
    let checkpoint: Value = serde_json::from_slice(&state)?;
    let start = checkpoint
        .pointer("/cursor/active_records/next_frame")
        .and_then(Value::as_u64)
        .ok_or("record task did not yield at a page boundary")?;
    assert!((1..u64::try_from(FRAMES)?).contains(&start));
    let mut snapshot = executor.case.try_clone()?;
    while step(&mut executor, &mut cursor)? {}
    let reference = executor.case.to_json()?;
    let work = executor.coordinator.work_bytes_charged();
    drop(executor);

    for (path, replacement) in [
        ("/cursor/active_records/records/0/4", json!(999)),
        ("/cursor/active_records/next_frame", json!(start + 1)),
    ] {
        let mut tampered = checkpoint.clone();
        *tampered.pointer_mut(path).ok_or("missing saved field")? = replacement;
        assert!(
            checkpoint::read(
                &mut snapshot,
                &plan,
                &policy,
                &serde_json::to_vec(&tampered)?,
                LIMIT,
                None,
            )
            .is_err()
        );
    }
    let (mut restored, mut cursor) =
        checkpoint::read(&mut snapshot, &plan, &policy, &state, LIMIT, None)?;
    let job = l2_workbench::job::Job::new("paged record rejection");
    restored.job = Some(super::super::JobProgress::new(job.clone()));
    while step(&mut restored, &mut cursor)? {}
    assert!(
        job.snapshot()?
            .recovery_transitions
            .records()
            .iter()
            .any(|item| item.outcome()
                == l2_workbench::job::RecoveryTransitionOutcome::InputContradicted)
    );

    assert_eq!(restored.coordinator.work_bytes_charged(), work);
    assert!(
        restored.case.to_json()? == reference,
        "resume changed the evidence"
    );
    assert_record_receipt(restored.case, &expected)
}

fn assert_record_receipt(case: &Case, expected: &[u8]) -> Result {
    assert!(case.blobs().iter().any(|b| b.bytes == expected));
    let counts = crate::recovery_ledger::RecordApplications::capture(case)?;
    assert_eq!(counts.selected_inputs, u64::try_from(expected.len() + 1)?);
    assert_eq!(counts.parsed_records, u64::try_from(expected.len())?);
    assert_eq!(counts.rejected_inputs, 1);
    assert_eq!(counts.pages, 9);
    assert_eq!(counts.assemblies, 1);
    let receipt = case
        .nodes()
        .iter()
        .find(|n| n.kind == "record_parse_receipt")
        .ok_or("missing receipt")?;
    assert_eq!(
        receipt.details.pointer("/paged_input/end_frame"),
        Some(&json!(FRAMES))
    );
    assert_eq!(
        receipt.details.pointer("/paged_input/rejected"),
        Some(&json!(1))
    );
    assert_eq!(
        receipt.details.get("input_count"),
        Some(&json!(expected.len() + 1))
    );
    Ok(())
}

fn mixed_fixture() -> Result<(Case, [u64; 3], Vec<u8>)> {
    let (mut case, run, mut expected) = fixture()?;
    let early = [1, 255, 1, 42, 1, 22, 2, 0];
    let input = case.add_bytes_node("tcp_byte_run", &early, vec![], json!({}))?;
    let receipt = case.add_node(
        "custom_protocol_framing_receipt",
        None,
        vec![],
        json!({
            "input_node":input,"frame_width":4,"frame_count":2,"input_length":early.len(),
            "status":"complete","trailing":null
        }),
    )?;
    let blob = case
        .node(input)
        .and_then(|n| n.blob.clone())
        .ok_or("source")?;
    let first = case.add_node(
        "record_application_run",
        Some(&blob),
        vec![],
        json!({
            "input_node":input,"receipt_node":receipt,"frame_width":4,"frame_count":2,
            "selected":2,"selector":null
        }),
    )?;
    let middle =
        case.add_bytes_node("custom_protocol_frame", &[1, 254, 1, 43], vec![], json!({}))?;
    // The last large run supplies only sequence values below 253
    expected.extend_from_slice(&[43, 42]);
    Ok((case, [first, middle, run], expected))
}

#[test]
fn mixed_record_pages_resume_inside_the_last_input() -> Result {
    let (mut case, sources, expected) = mixed_fixture()?;
    let plan = RecoveryPlan::default();
    let mut policy = normal_policy(&case)?;
    policy.record_limits.max_report_bytes = 3 * 1024 * 1024;
    let mut executor = test_support::build_executor(&mut case, &plan, &policy)?;
    let task = RecoveryTask::AssembleRecords(test_support::test_schema());
    let enqueue = executor
        .coordinator
        .enqueue_nodes(executor.case, &sources, task.clone())?;
    executor.record_enqueue(enqueue, &task, &sources)?;
    let mut cursor = SchedulerCursor::default();
    cursor.phase = SchedulerPhase::Running;
    for _ in 0..3 {
        assert!(
            step(&mut executor, &mut cursor)?,
            "did not checkpoint each physical source"
        );
    }
    let mut state = Vec::new();
    checkpoint::write(&executor, &cursor, &mut state, LIMIT)?;
    let mut saved: Value = serde_json::from_slice(&state)?;
    let position = saved
        .pointer_mut("/cursor/active_records/current_input")
        .ok_or("missing multi-input cursor")?;
    assert_eq!(position, &json!(2));
    *position = json!(1);
    let mut snapshot = executor.case.try_clone()?;
    while step(&mut executor, &mut cursor)? {}
    let reference = executor.case.to_json()?;
    let work = executor.coordinator.work_bytes_charged();
    drop(executor);
    assert!(
        checkpoint::read(
            &mut snapshot,
            &plan,
            &policy,
            &serde_json::to_vec(&saved)?,
            LIMIT,
            None
        )
        .is_err()
    );
    let (mut restored, mut cursor) =
        checkpoint::read(&mut snapshot, &plan, &policy, &state, LIMIT, None)?;
    while step(&mut restored, &mut cursor)? {}
    assert_eq!(restored.coordinator.work_bytes_charged(), work);
    assert!(
        restored.case.to_json()? == reference,
        "resume changed evidence"
    );
    assert!(restored.case.blobs().iter().any(|b| b.bytes == expected));
    let counts = crate::recovery_ledger::RecordApplications::capture(restored.case)?;
    assert_eq!(counts.selected_inputs, u64::try_from(expected.len() + 2)?);
    assert_eq!(counts.parsed_records, u64::try_from(expected.len())?);
    assert_eq!(
        (counts.rejected_inputs, counts.pages, counts.assemblies),
        (2, 10, 1)
    );
    let [first, _, last] = sources;
    let rejected: Vec<_> = restored
        .case
        .edges()?
        .iter()
        .filter(|e| e.relation == "record_parse_rejected")
        .map(|e| e.from)
        .collect();
    assert_eq!(rejected, [first, last]);
    let inputs: Vec<_> = restored
        .case
        .edges()?
        .iter()
        .filter(|e| e.relation == "record_assembly")
        .map(|e| e.to)
        .collect();
    assert_eq!(inputs, sources);
    Ok(())
}
