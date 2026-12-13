use super::support::{
    TestResult, bridge, entry, interface, segmentation_policy, v2_policy, with_guest,
};
use l2_audit::{
    CoverageStatus, Disposition, PlannerInput, Policy, Protocol, Quality, RiskClass,
    SegmentExpectations, assess, plan_passive,
};
use std::collections::{BTreeMap, BTreeSet};

const SCOPED_CHECKS: [&str; 11] = [
    "CTRL-POLICY-001",
    "DOT1X-POLICY-001",
    "LLDP-002",
    "SEG-001",
    "STP-002",
    "STP-003",
    "VLAN-001",
    "VLAN-002",
    "VLAN-003",
    "VLAN-004",
    "VLAN-QINQ-001",
];

#[test]
fn policy_requires_capture_matching_source() -> TestResult {
    let policy: Policy = serde_json::from_str(
        r#"{"schema_version":2,"segments":{"guest":{"lldp":"forbidden"}},"ports":[{"section":0,"index":7,"segment":"guest","role":"access"}]}"#,
    )?;
    policy.validate()?;

    assert_eq!(
        entry(
            &assess(&[interface(8)], &policy, &Quality::default())?.plan,
            "LLDP-002"
        )?
        .coverage,
        CoverageStatus::NotApplicable
    );
    assert_eq!(
        entry(
            &assess(&[interface(7)], &policy, &Quality::default())?.plan,
            "LLDP-002"
        )?
        .coverage,
        CoverageStatus::Tested
    );

    let flat = Policy {
        allowed_vlans: Some(vec![10]),
        ..Policy::default()
    };
    let unavailable = plan_passive(&PlannerInput::new().with_capture_available(false), &flat);
    assert_eq!(
        entry(&unavailable, "VLAN-001")?.coverage,
        CoverageStatus::NotApplicable
    );

    let default_source = plan_passive(&PlannerInput::new(), &flat);
    assert!(entry(&default_source, "VLAN-001")?.applicable);
    let non_default = plan_passive(&PlannerInput::from_interfaces(&[interface(8)]), &flat);
    assert!(!entry(&non_default, "VLAN-001")?.applicable);

    let no_capture = plan_passive(
        &PlannerInput::new()
            .with_protocol(Protocol::Lldp)
            .with_capture_available(false),
        &Policy::default(),
    );
    let lldp = entry(&no_capture, "LLDP-001")?;
    assert!(!lldp.applicable && lldp.coverage == CoverageStatus::NotApplicable);
    Ok(())
}

#[test]
fn legacy_fields_keep_independent_scope() -> TestResult {
    let policy = Policy {
        allowed_vlans: Some(vec![10]),
        allow_untagged: Some(true),
        allow_priority_tagged: Some(false),
        max_vlan_depth: Some(2),
        expected_stp_bridge: Some(bridge()),
        ..Policy::default()
    };
    let plan = plan_passive(&PlannerInput::new().with_protocol(Protocol::Stp), &policy);
    for check_id in ["STP-002", "VLAN-001", "VLAN-002", "VLAN-003", "VLAN-004"] {
        assert!(entry(&plan, check_id)?.applicable, "{check_id}");
    }
    Ok(())
}

#[test]
fn scoped_and_unspecified_policy_fields() -> TestResult {
    let mut scoped = SegmentExpectations {
        allowed_vlans: Some(BTreeSet::new()),
        priority_tagged: Disposition::Forbidden,
        untagged: Disposition::Allowed,
        max_vlan_depth: Some(1),
        expected_stp_bridge: Some(bridge()),
        lldp: Disposition::Forbidden,
        stp_endpoint: Disposition::Forbidden,
        require_8021x: Some(true),
        protocols: BTreeMap::from([(Protocol::Dtp, Disposition::Forbidden)]),
        isolation_from: BTreeSet::from(["other".into()]),
        allow_to: BTreeSet::new(),
    };
    let policy = v2_policy(
        [
            ("scoped", scoped.clone()),
            ("other", SegmentExpectations::default()),
        ],
        [(7, "scoped")],
    );
    policy.validate()?;

    let matched_in = PlannerInput::from_interfaces(&[interface(7)]).with_protocol(Protocol::Stp);
    let unmatched_in = PlannerInput::from_interfaces(&[interface(8)]).with_protocol(Protocol::Stp);
    let matched = plan_passive(&matched_in, &policy);
    let unmatched = plan_passive(&unmatched_in, &policy);
    for check_id in SCOPED_CHECKS {
        assert!(entry(&matched, check_id)?.applicable, "{check_id}");
        assert!(!entry(&unmatched, check_id)?.applicable, "{check_id}");
    }

    // Omitted fields remain unspecified even when the segment has other fields
    scoped.allowed_vlans = None;
    let omitted = v2_policy(
        [
            ("scoped", scoped),
            ("other", SegmentExpectations::default()),
        ],
        [(7, "scoped")],
    );
    assert!(!entry(&plan_passive(&matched_in, &omitted), "VLAN-001")?.applicable);

    let empty = v2_policy(
        [("segment", SegmentExpectations::default())],
        [(7, "segment")],
    );
    let empty_plan = plan_passive(&matched_in, &empty);
    for check_id in SCOPED_CHECKS
        .into_iter()
        .filter(|id| *id != "DOT1X-POLICY-001")
    {
        assert!(!entry(&empty_plan, check_id)?.applicable, "{check_id}");
    }
    Ok(())
}

#[test]
fn bound_vs_unbound_and_unscoped_sources() -> TestResult {
    let scoped = SegmentExpectations {
        allowed_vlans: Some(BTreeSet::from([10])),
        ..SegmentExpectations::default()
    };
    let mixed = v2_policy(
        [
            ("scoped", scoped.clone()),
            ("unspecified", SegmentExpectations::default()),
        ],
        [(0, "scoped"), (1, "unspecified")],
    );
    mixed.validate()?;
    let planned = plan_passive(
        &PlannerInput::from_interfaces(&[interface(0), interface(1)]),
        &mixed,
    );
    let vlan = entry(&planned, "VLAN-001")?;
    assert!(vlan.applicable && vlan.coverage == CoverageStatus::NotTested);
    assert!(
        vlan.missing_requirements
            .iter()
            .any(|m| m.contains("allowed-VLAN") && m.contains("every matched"))
    );

    let bound = v2_policy([("scoped", scoped)], [(0, "scoped"), (2, "scoped")]);
    bound.validate()?;
    for second in [1, 2] {
        let plan = plan_passive(
            &PlannerInput::from_interfaces(&[interface(0), interface(second)]),
            &bound,
        );
        assert_eq!(entry(&plan, "VLAN-001")?.coverage, CoverageStatus::Tested);
    }
    Ok(())
}

#[test]
fn passive_recommendations_require_qinq_policy() -> TestResult {
    let plan = plan_passive(&PlannerInput::new(), &segmentation_policy());
    assert!(
        plan.recommendations
            .iter()
            .all(|rec| rec.risk != RiskClass::Disruptive)
    );
    assert_eq!(
        entry(&plan, "VLAN-QINQ-001")?.coverage,
        CoverageStatus::NotApplicable
    );
    assert!(entry(&plan, "STORM-001")?.applicable && !entry(&plan, "STORM-001")?.recommendation);

    let qinq = with_guest(|seg| seg.max_vlan_depth = Some(1))?;
    assert!(entry(&plan_passive(&PlannerInput::new(), &qinq), "VLAN-QINQ-001")?.applicable);
    Ok(())
}
