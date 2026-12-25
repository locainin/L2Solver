use super::*;

#[test]
fn an_unrelated_case_suffix_reuses_the_record_snapshot_and_charges_only_the_suffix()
-> TestResult<()> {
    let mut case = Case::new();
    case.add_blob(b"initial evidence")?;
    let initial_plan = std::sync::Arc::new(super::super::super::record_discovery::collect_plan(
        &case,
        RecordSchemaProposalLimits::default(),
    )?);
    let snapshot = RecordDiscoverySnapshot::new(&case, initial_plan);

    case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    let suffix_bound = snapshot.node_suffix_scan_bound(&case)?;
    let admission = preflight_scan(suffix_bound, suffix_bound, || {
        let inspection = snapshot.inspect_case_suffix(&case)?;
        Ok((inspection.0, inspection.1))
    })?;

    let ScanAdmission::Scanned { value, work } = admission else {
        return Err("exact suffix-scan boundary must admit the inspection".into());
    };
    assert!(value);
    assert_eq!(
        work,
        "unrelated_evidence".len() + std::mem::size_of::<u64>()
    );
    assert!(work < case_scan_work_bounds(&case)?.record);
    Ok(())
}

#[test]
fn a_new_materialized_frame_invalidates_the_record_snapshot() -> TestResult<()> {
    let mut case = Case::new();
    let initial_plan = std::sync::Arc::new(super::super::super::record_discovery::collect_plan(
        &case,
        RecordSchemaProposalLimits::default(),
    )?);
    let snapshot = RecordDiscoverySnapshot::new(&case, initial_plan);
    case.add_node("custom_protocol_frame", None, Vec::new(), json!({}))?;

    let (matches_case, work) = snapshot.inspect_case_suffix(&case)?;

    assert!(!matches_case);
    assert_eq!(
        work,
        "custom_protocol_frame".len() + std::mem::size_of::<u64>()
    );
    Ok(())
}

#[test]
fn a_late_materialization_edge_invalidates_an_existing_record_snapshot() -> TestResult<()> {
    let mut case = case_with_materialized_frame()?;
    let plan = std::sync::Arc::new(super::super::super::record_discovery::collect_plan(
        &case,
        RecordSchemaProposalLimits::default(),
    )?);
    assert!(super::super::super::record_discovery::plan_has_inputs(
        &plan
    ));
    let snapshot = RecordDiscoverySnapshot::new(&case, plan);
    let frame_id = case
        .nodes()
        .iter()
        .find(|node| node.kind == "custom_protocol_frame")
        .ok_or("materialized frame is missing")?
        .id;
    let late_receipt = case.add_node(
        "custom_protocol_framing_receipt",
        None,
        Vec::new(),
        json!({"representation":"late receipt"}),
    )?;
    case.add_edge(Edge {
        from: late_receipt,
        to: frame_id,
        relation: "materialized".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "Late receipt changes frame eligibility".to_owned(),
    })?;

    let suffix_bound = snapshot.node_suffix_scan_bound(&case)?;
    let admission = preflight_scan(suffix_bound, suffix_bound, || {
        let inspection = snapshot.inspect_case_suffix(&case)?;
        Ok((inspection.0, inspection.1))
    })?;

    let ScanAdmission::Scanned { value, work } = admission else {
        return Err("exact edge-suffix boundary must admit inspection".into());
    };
    assert!(!value);
    assert_eq!(
        work,
        "custom_protocol_framing_receipt".len()
            + std::mem::size_of::<u64>()
            + "materialized".len()
            + "Late receipt changes frame eligibility".len()
            + 17
            + "custom_protocol_framing_receipt".len()
            + "custom_protocol_frame".len()
    );
    Ok(())
}

#[test]
fn normal_policy_record_snapshot_is_charged_once_when_execution_reuses_it() -> TestResult<()> {
    let mut case = Case::new();
    case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    let policy = super::super::super::normal_policy(&case)?;
    let expected_initial_scan = policy
        .record_discovery_snapshot
        .as_ref()
        .ok_or("normal policy must keep its record plan")?
        .scan_work();

    let outcome = super::super::super::execute(
        &mut case,
        &super::super::super::RecoveryPlan {
            discover_records: true,
            ..super::super::super::RecoveryPlan::default()
        },
        &policy,
    )?;

    assert_eq!(
        outcome.resources.record_phase_work_charged,
        expected_initial_scan,
    );
    Ok(())
}

#[test]
fn framing_scan_at_exact_manual_policy_bound_is_admitted() -> TestResult<()> {
    let mut case = Case::new();
    for _ in 0..16 {
        case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    }
    let mut policy = super::super::super::normal_policy(&case)?;
    let bound = case_scan_work_bounds(&case)?.framing;
    let actual_work = super::super::super::framing_discovery::scan_work(
        &super::super::super::framing_discovery::collect_plan(&case, ProtocolLimits::default())?,
    );
    policy.framing_discovery_plan = None;
    policy.record_discovery_snapshot = None;
    policy.resources.max_work_bytes = bound;

    let outcome = super::super::super::execute(
        &mut case,
        &super::super::super::RecoveryPlan {
            discover_framing: true,
            ..super::super::super::RecoveryPlan::default()
        },
        &policy,
    )?;

    assert_eq!(outcome.resources.work_charged_bytes, actual_work);
    assert!(actual_work <= bound);
    assert!(!outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::super::RecoveryOmission::ResourceExhausted {
            task: super::super::super::RecoveryTask::FramingDiscovery,
            resource: l2_workbench::recovery::RecoveryResource::WorkBytes,
            ..
        }
    )));
    Ok(())
}

#[test]
fn framing_scan_one_below_manual_policy_bound_is_omitted_before_collection() -> TestResult<()> {
    let mut case = Case::new();
    for _ in 0..16 {
        case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    }
    let mut policy = super::super::super::normal_policy(&case)?;
    let bound = case_scan_work_bounds(&case)?.framing;
    policy.framing_discovery_plan = None;
    policy.record_discovery_snapshot = None;
    policy.resources.max_work_bytes = bound.checked_sub(1).ok_or("bound must be positive")?;

    let outcome = super::super::super::execute(
        &mut case,
        &super::super::super::RecoveryPlan {
            discover_framing: true,
            ..super::super::super::RecoveryPlan::default()
        },
        &policy,
    )?;

    assert_eq!(outcome.resources.work_charged_bytes, 0);
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::super::RecoveryOmission::ResourceExhausted {
            task: super::super::super::RecoveryTask::FramingDiscovery,
            resource: l2_workbench::recovery::RecoveryResource::WorkBytes,
            used: 0,
            requested,
            ..
        } if *requested == bound
    )));
    Ok(())
}

#[test]
fn record_case_scan_succeeds_at_the_exact_remaining_safe_bound() -> TestResult<()> {
    let (mut case, mut policy, initial_work, suffix_work, scan_bound, actual_scan_work) =
        case_with_invalidated_record_snapshot()?;
    let limit = initial_work
        .checked_add(suffix_work)
        .and_then(|work| work.checked_add(scan_bound))
        .ok_or("record scan boundary overflowed")?;
    policy.resources.max_work_bytes = limit;
    policy.record_phase_work_limit = limit;

    let outcome = super::super::super::execute(
        &mut case,
        &super::super::super::RecoveryPlan {
            discover_records: true,
            ..super::super::super::RecoveryPlan::default()
        },
        &policy,
    )?;

    assert_eq!(
        outcome.resources.record_phase_work_charged,
        initial_work + suffix_work + actual_scan_work,
    );
    assert!(!outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::super::RecoveryOmission::ResourceExhausted {
            task: super::super::super::RecoveryTask::RecordDiscovery,
            resource: l2_workbench::recovery::RecoveryResource::WorkBytes,
            ..
        }
    )));
    Ok(())
}

#[test]
fn record_case_scan_one_unit_below_its_safe_bound_is_omitted_before_full_scan() -> TestResult<()> {
    let (mut case, mut policy, initial_work, suffix_work, scan_bound, _) =
        case_with_invalidated_record_snapshot()?;
    let limit = initial_work
        .checked_add(suffix_work)
        .and_then(|work| work.checked_add(scan_bound))
        .and_then(|work| work.checked_sub(1))
        .ok_or("record scan one-below boundary underflowed")?;
    policy.resources.max_work_bytes = limit;
    policy.record_phase_work_limit = limit;

    let outcome = super::super::super::execute(
        &mut case,
        &super::super::super::RecoveryPlan {
            discover_records: true,
            ..super::super::super::RecoveryPlan::default()
        },
        &policy,
    )?;

    assert_eq!(
        outcome.resources.record_phase_work_charged,
        initial_work + suffix_work
    );
    assert!(outcome.omissions.iter().any(|omission| matches!(
        omission,
        super::super::super::RecoveryOmission::ResourceExhausted {
            task: super::super::super::RecoveryTask::RecordDiscovery,
            resource: l2_workbench::recovery::RecoveryResource::WorkBytes,
            used,
            requested,
            ..
        } if *used == initial_work + suffix_work && *requested == scan_bound
    )));
    Ok(())
}
