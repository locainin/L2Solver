use super::support::{TestResult, entry, segmentation_policy, with_guest};
use l2_audit::{
    Capability, CoverageStatus, Disposition, PlannerInput, Policy, Protocol, RiskClass,
    plan_passive,
};

#[test]
fn active_and_passive_segmentation_requirements() -> TestResult {
    let stp_plan = plan_passive(
        &PlannerInput::new().with_protocol(Protocol::Stp),
        &segmentation_policy(),
    );
    let seg = entry(&stp_plan, "SEG-001")?;
    assert!(seg.applicable && seg.coverage == CoverageStatus::NotTested);
    assert!(seg.missing_requirements.iter().any(|m| m.contains("agent")));
    let guard = entry(&stp_plan, "STP-GUARD-001")?;
    assert!(guard.applicable);
    assert!(
        guard
            .missing_requirements
            .iter()
            .any(|m| m.contains("transmit"))
    );

    let active_in = PlannerInput::new()
        .with_protocol(Protocol::Stp)
        .with_agent_count(2)?
        .with_capability(Capability::ActiveTransmit);
    let active_plan = plan_passive(&active_in, &segmentation_policy());
    let active_seg = entry(&active_plan, "SEG-001")?;
    assert!(active_seg.applicable && active_seg.coverage == CoverageStatus::NotTested);
    assert!(
        active_seg
            .missing_requirements
            .iter()
            .all(|m| !m.contains("agent") && !m.contains("transmit"))
    );
    assert!(active_seg.reason.contains("passive planner"));

    let no_policy_plan = plan_passive(&active_in, &Policy::default());
    let no_policy_seg = entry(&no_policy_plan, "SEG-001")?;
    assert!(!no_policy_seg.applicable && no_policy_seg.coverage == CoverageStatus::NotApplicable);
    assert!(
        no_policy_seg
            .missing_requirements
            .iter()
            .any(|m| m.contains("directed segmentation"))
    );
    Ok(())
}

#[test]
fn control_and_endpoint_policies_tested() -> TestResult {
    let policy = with_guest(|seg| {
        seg.protocols.insert(Protocol::Dtp, Disposition::Forbidden);
        seg.lldp = Disposition::Forbidden;
        seg.stp_endpoint = Disposition::Forbidden;
    })?;
    let plan = plan_passive(&PlannerInput::new(), &policy);
    for check_id in ["CTRL-POLICY-001", "LLDP-002", "STP-003"] {
        let planned = entry(&plan, check_id)?;
        assert!(planned.applicable, "{check_id}");
        assert_eq!(planned.coverage, CoverageStatus::Tested, "{check_id}");
        assert_eq!(planned.risk, RiskClass::Passive, "{check_id}");
    }

    let empty = plan_passive(&PlannerInput::new(), &Policy::default());
    for check_id in [
        "LLDP-002",
        "STP-003",
        "DOT1X-001",
        "DTP-001",
        "DHCP-001",
        "IPV6-001",
    ] {
        let planned = entry(&empty, check_id)?;
        assert!(!planned.applicable && !planned.recommendation, "{check_id}");
        assert_eq!(
            planned.coverage,
            CoverageStatus::NotApplicable,
            "{check_id}"
        );
    }
    Ok(())
}

#[test]
fn required_8021x_and_agent_bound() -> TestResult {
    let policy: Policy = serde_json::from_str(
        r#"{"schema_version":2,"segments":{"workstation":{"require_8021x":true}},"ports":[{"section":0,"index":0,"segment":"workstation","role":"access"}]}"#,
    )?;
    policy.validate()?;

    let plan = plan_passive(&PlannerInput::new(), &policy);
    let planned = entry(&plan, "DOT1X-POLICY-001")?;
    assert!(planned.applicable && planned.recommendation);
    assert_eq!(planned.coverage, CoverageStatus::NotTested);
    assert!(
        planned
            .missing_requirements
            .iter()
            .any(|m| m.contains("transmit"))
    );

    let unavailable = plan_passive(&PlannerInput::new().with_capture_available(false), &policy);
    assert_eq!(
        entry(&unavailable, "DOT1X-POLICY-001")?.coverage,
        CoverageStatus::NotApplicable
    );
    assert!(PlannerInput::new().with_agent_count(65).is_err());
    Ok(())
}
