use super::*;

pub(super) fn aligned_archive(contents: &[u8]) -> TestResult<Vec<u8>> {
    super::super::super::test_support::aligned_stored_zip(b"data.bin", contents, b'~', 5)
}

pub(super) fn message_parts(archive: &[u8], identifier: [u8; 3]) -> TestResult<Vec<Vec<u8>>> {
    archive
        .as_chunks::<5>()
        .0
        .iter()
        .enumerate()
        .map(|(index, payload)| {
            let mut frame = Vec::with_capacity(11);
            frame.extend_from_slice(&u16::try_from(index)?.to_be_bytes());
            frame.push(u8::try_from(payload.len())?);
            frame.extend_from_slice(&identifier);
            frame.extend_from_slice(payload);
            Ok(frame)
        })
        .collect()
}

pub(super) fn assert_distinct_funnel_cohorts(
    summary: &serde_json::Value,
    source: &str,
    sessions: &[super::super::UnframedSession],
) -> TestResult<()> {
    let cohorts = summary
        .get("cohorts")
        .and_then(serde_json::Value::as_array)
        .ok_or("per-cohort funnel is missing")?;
    assert_eq!(cohorts.len(), 2, "distinct scopes must not be merged");
    let source_digest = source
        .strip_prefix("sha256:")
        .ok_or("invalid source identity")?;
    for group in sessions.as_chunks::<2>().0 {
        let session_nodes = group
            .iter()
            .map(|session| session.episode_node)
            .collect::<Vec<_>>();
        let cohort = cohorts
            .iter()
            .find(|cohort| cohort.get("sessions") == Some(&serde_json::json!(session_nodes)))
            .ok_or("funnel must retain each cohort's distinct session identities")?;
        assert_eq!(
            cohort.get("source_sha256"),
            Some(&serde_json::json!(source_digest))
        );
        assert!(
            cohort
                .get("cohort_sha256")
                .and_then(serde_json::Value::as_str)
                .is_some()
        );
        let stages = cohort
            .get("stages")
            .and_then(serde_json::Value::as_array)
            .ok_or("cohort stages are missing")?;
        assert!(
            stages.iter().any(|stage| {
                stage.get("stage") == Some(&serde_json::json!("schema"))
                    && stage
                        .get("candidates_with_survivors")
                        .and_then(serde_json::Value::as_u64)
                        .is_some_and(|count| count > 0)
            }),
            "a surviving schema must be attributed to its cohort"
        );
    }
    Ok(())
}

pub(super) fn assert_pipeline_progress(case: &Case, job: &Job) -> TestResult<()> {
    let snapshot = job.snapshot()?;
    let applied_inputs = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "record_parse_receipt")
        .map(|node| -> TestResult<usize> {
            let blob_id = node.blob.as_deref().ok_or("record receipt has no bytes")?;
            let blob = case.blob(blob_id).ok_or("record receipt blob is missing")?;
            let receipt: serde_json::Value = serde_json::from_slice(&blob.bytes)?;
            Ok(receipt
                .get("inputs")
                .and_then(serde_json::Value::as_array)
                .ok_or("record receipt omitted input applications")?
                .len())
        })
        .collect::<TestResult<Vec<_>>>()?
        .into_iter()
        .sum::<usize>();
    assert!(applied_inputs > 0);
    assert_eq!(
        snapshot.counters.get(&Counter::RecordInputApplications),
        Some(&u64::try_from(applied_inputs)?),
        "only committed parser input applications are counted, including repeated schema trials"
    );
    let records = snapshot.recovery_transitions.records();
    assert!(
        records
            .iter()
            .any(|record| record.stage() == RecoveryTransitionStage::Schema
                && record.outcome() == RecoveryTransitionOutcome::LearningSampleOmitted),
        "bounded learning samples are reported separately from input eligibility failures"
    );
    for (stage, disposition) in [
        (
            RecoveryTransitionStage::Framing,
            RecoveryTransitionOutcome::Derived,
        ),
        (
            RecoveryTransitionStage::Schema,
            RecoveryTransitionOutcome::ReportRetained,
        ),
        (
            RecoveryTransitionStage::Assembly,
            RecoveryTransitionOutcome::Derived,
        ),
        (
            RecoveryTransitionStage::Validation,
            RecoveryTransitionOutcome::Validated,
        ),
    ] {
        let observed = records
            .iter()
            .find(|record| record.stage() == stage && record.outcome() == disposition)
            .ok_or("expected observed pipeline transition is missing")?;
        let Some(RecoveryTransitionSample::Candidate(sample)) = observed.sample() else {
            return Err("candidate transition must retain a bounded evidence reference".into());
        };
        let node = case
            .node(sample.input_node_id)
            .ok_or("transition input node is missing")?;
        let blob = node.blob.as_deref().ok_or("transition input has no blob")?;
        let expected = blob
            .strip_prefix("sha256:")
            .and_then(l2_workbench::parse_sha256_digest);
        assert_eq!(
            expected,
            Some(sample.input_blob_sha256),
            "transition input identity must bind the exact Case bytes"
        );
        assert!(
            sample
                .evidence_node_id
                .is_some_and(|node_id| case.node(node_id).is_some()),
            "completed events must identify their retained evidence"
        );
    }
    Ok(())
}

pub(super) fn alternative_schema() -> l2_workbench::protocol::RecordSchema {
    use l2_workbench::protocol::{
        ByteField, ByteOrder, IntegerField, RecordCount, RecordLengthMeaning, RecordSchema,
    };
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 3,
            width: 3,
        },
        sequence: IntegerField {
            offset: 0,
            width: 2,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 2,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        data_offset: 6,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}
