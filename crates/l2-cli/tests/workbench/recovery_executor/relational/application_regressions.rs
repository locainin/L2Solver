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
