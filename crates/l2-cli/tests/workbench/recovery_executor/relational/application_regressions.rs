use super::*;
use crate::workbench::recovery_executor::relational::{
    RelationalCohortKey, RelationalLane, regression_frame, search,
};
use l2_workbench::protocol::{
    Direction, RelationalSessionId, RelationalTransformEvaluationContext,
};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

fn rule(index: usize, status: GateStatus, frame_bytes: usize) -> RetainedRelationalRule {
    RetainedRelationalRule {
        candidate_index: index,
        evidence_priority: status.priority(),
        outputs: Vec::new(),
        decoded_frames: vec![regression_frame(1, vec![0; frame_bytes])],
        accepted_schema: None,
        decoded_alias: None,
        aggregate_aliases: Vec::new(),
    }
}

#[test]
fn stronger_rule_evicts_weaker_rules_under_byte_budget_before_slot_limit() -> TestResult {
    let (mut retained, mut bytes) = (Vec::new(), 0);
    let weak = rule(0, GateStatus::StructurallySupported, 8);
    assert!(matches!(
        retain_relational_rule(&mut retained, &mut bytes, 8, 10, weak)?,
        RetainOutcome::Retained(_)
    ));
    // A free slot exists, but only eviction can free enough bytes
    let strong = rule(1, GateStatus::ArtifactValidated, 8);
    let RetainOutcome::Retained(evicted) =
        retain_relational_rule(&mut retained, &mut bytes, 8, 10, strong)?
    else {
        return Err("artifact-validated rule was dropped behind a weaker rule".into());
    };
    assert_eq!(evicted.first().map(|rule| rule.candidate_index), Some(0));
    assert_eq!(retained.first().map(|rule| rule.candidate_index), Some(1));
    assert_eq!(bytes, 8);
    Ok(())
}

#[test]
fn weaker_rule_never_evicts_and_multiple_weak_rules_can_be_evicted() -> TestResult {
    let (mut retained, mut bytes) = (Vec::new(), 0);
    for index in 0..2 {
        let weak = rule(index, GateStatus::StructurallySupported, 4);
        retain_relational_rule(&mut retained, &mut bytes, 8, 10, weak)?;
    }
    let weaker = rule(5, GateStatus::Pending, 4);
    assert!(matches!(
        retain_relational_rule(&mut retained, &mut bytes, 8, 10, weaker)?,
        RetainOutcome::Rejected
    ));
    let strong = rule(9, GateStatus::ArtifactValidated, 10);
    let RetainOutcome::Retained(evicted) =
        retain_relational_rule(&mut retained, &mut bytes, 8, 10, strong)?
    else {
        return Err("strong rule needed two evictions".into());
    };
    assert_eq!(evicted.len(), 2);
    assert_eq!((retained.len(), bytes), (1, 10));
    Ok(())
}

#[test]
fn duplicate_aggregate_alias_stays_artifact_validated() -> TestResult {
    let context = RelationalDiscoveryContext {
        lane: RelationalLane::Normal,
        key: RelationalCohortKey {
            source_id: "source".into(),
            scope_json: "scope".into(),
            endpoints_json: "{}".into(),
            direction: Direction::FirstToSecond,
            framing_rule_json: "framed".into(),
            schema_json: "{}".into(),
        },
        sample_node_ids: Vec::new(),
        samples: Vec::new(),
        sessions_available: 2,
        omitted_sessions: 0,
        omitted_samples: 0,
        source_eligibility_omissions: 0,
        input_coverage_complete: true,
    };
    let plan = RelationalTransformPlan::default();
    let report = search::empty_gate_report(&RelationalTransformEvaluationContext {
        discovery_sessions: &[],
        heldout_sessions: &[],
        work_bytes_remaining: 0,
    });
    let mut application = CandidateApplication::new(
        &context,
        &[],
        &plan,
        ArtifactValidationPolicy::default(),
        0,
        &report,
        None,
    )?;
    let output = RelationalAppliedOutput {
        session: RelationalSessionId {
            source: "source".into(),
            scope: "scope".into(),
            session: 1,
        },
        session_order: 1,
        seed_sample: 1,
        payload_mappings: Vec::new(),
        bytes: vec![1, 2, 3],
        parser_validation_deferred: false,
        work_bytes: 3,
    };
    let aggregate = || AggregateOutput {
        bytes: vec![1, 2, 3],
        payload_mappings: Vec::new(),
        seed_samples: vec![1],
        session_ids: vec![1],
        session_orders: vec![1],
        session_work: 3,
    };
    let digest = sha256(&[1, 2, 3]);
    application.aliases.insert((vec![1], digest.clone()));
    let format = l2_workbench::artifact::ArtifactValidationFormat::Png;
    let outcome = application.make_aggregate_output(
        0,
        format,
        std::slice::from_ref(&output),
        aggregate(),
        digest,
    )?;
    // The duplicate keeps its validated status but contributes no second output
    assert!(matches!(
        outcome,
        AggregateValidation::Validated {
            output: None,
            alias: None
        }
    ));
    Ok(())
}

#[test]
fn coverage_distinguishes_pending_evidence_and_blockers() -> TestResult {
    use serde_json::json;
    let check = |index, status, limit: Option<usize>, retention| {
        json!({
            "candidate_index":index, "status":status,
            "work_limited_at":limit, "retention_limited":retention
        })
    };
    let aggregate = |index, status| json!({"candidate_index":index, "status":status});
    let checks = [
        check(0, "pending", None, false),
        check(1, "pending", Some(0), false),
        check(2, "contradicted", None, false),
        check(3, "structurally_supported", None, true),
        check(4, "contradicted", None, false),
    ];
    let aggregates = [
        aggregate(0, "rejected"),
        aggregate(1, "unresolved_on_aggregate_work_limit"),
        aggregate(2, "unresolved_on_aggregate_byte_limit"),
        aggregate(3, "omitted_on_parser_budget"),
        aggregate(4, "rejected"),
    ];
    let coverage =
        ApplicationCoverage::summarize(true, 0..5, true, &checks, &aggregates).ok_or("coverage")?;
    assert_eq!(
        serde_json::to_value(coverage)?,
        json!({
            "input_incomplete":false, "evaluated_rules":1, "pending_evidence_rules":1,
            "blocked_rules":3, "work_limited_rules":1, "byte_limited_rules":1,
            "parser_limited_rules":1, "retention_limited_rules":1
        })
    );
    for ((check, aggregate), expected) in checks.iter().zip(&aggregates).zip([
        Some("application_pending_evidence"),
        Some("application_work_limit"),
        Some("application_byte_limit"),
        Some("application_parser_limit"),
        None,
    ]) {
        let index = usize::try_from(
            check
                .get("candidate_index")
                .and_then(serde_json::Value::as_u64)
                .ok_or("index")?,
        )?;
        let coverage = ApplicationCoverage::summarize(
            true,
            std::iter::once(index),
            true,
            std::slice::from_ref(check),
            std::slice::from_ref(aggregate),
        )
        .ok_or("single rule")?;
        assert_eq!(coverage.reason(), expected);
    }
    let incomplete = ApplicationCoverage::summarize(false, 0..0, true, &[], &[]).ok_or("input")?;
    assert_eq!(incomplete.reason(), Some("application_incomplete_input"));
    Ok(())
}

#[test]
fn coverage_rejects_duplicate_and_unrecognized_receipts() {
    let check = serde_json::json!({"candidate_index":1, "status":"pending",
        "work_limited_at":null, "retention_limited":false});
    let aggregate = serde_json::json!({"candidate_index":1, "status":"rejected"});
    assert!(
        ApplicationCoverage::summarize(
            true,
            1..3,
            true,
            &[check.clone(), check.clone()],
            &[aggregate.clone(), aggregate]
        )
        .is_none()
    );
    let unknown = serde_json::json!({"candidate_index":1, "status":"unknown_resource_limit"});
    assert!(ApplicationCoverage::summarize(true, 1..2, true, &[check], &[unknown]).is_none());
}
