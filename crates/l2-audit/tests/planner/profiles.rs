use super::support::{TestResult, entry};
use l2_audit::{
    AssessmentProfile, Capability, PlannerInput, Policy, PortRole, Protocol, Requirement,
    RequirementKind, RiskClass, plan_passive,
};

#[test]
fn profile_and_requirement_kinds() -> TestResult {
    assert_eq!(
        Requirement::Capability(Capability::ActiveTransmit).kind(),
        RequirementKind::Capability
    );
    assert_eq!(
        Requirement::DiscoveryHint(Protocol::Dtp).kind(),
        RequirementKind::DiscoveryHint
    );

    let opportunistic = plan_passive(&PlannerInput::new(), &Policy::default());
    assert!(!entry(&opportunistic, "DTP-001")?.applicable);

    let standard = plan_passive(
        &PlannerInput::new()
            .with_profile(AssessmentProfile::Standard)
            .with_port_role(PortRole::EndpointAccess),
        &Policy::default(),
    );
    let dtp = entry(&standard, "DTP-001")?;
    assert!(dtp.applicable && dtp.risk == RiskClass::Stateful);
    assert!(
        dtp.missing_requirements
            .iter()
            .any(|item| item.contains("transmit"))
    );

    let full = plan_passive(
        &PlannerInput::new().with_profile(AssessmentProfile::Full),
        &Policy::default(),
    );
    for check_id in ["DTP-001", "DHCP-001", "IPV6-001", "STP-GUARD-001"] {
        let planned = entry(&full, check_id)?;
        assert!(planned.applicable && planned.recommendation, "{check_id}");
    }
    assert!(!entry(&full, "DTP-OBS-001")?.applicable);
    Ok(())
}
