use super::support::{TestResult, bridge, entry, interface, root_interface, v2_policy};
use l2_audit::{CoverageStatus, PlannerInput, Policy, SegmentExpectations, plan_passive};

#[test]
fn root_policy_requires_root_advertisement_from_every_source() -> TestResult {
    let legacy = Policy {
        expected_stp_root: Some("00:11:22:33:44:55".into()),
        ..Policy::default()
    };
    let mut tcn_only = interface(0);
    tcn_only.stp_frames = 1;
    let planned = plan_passive(&PlannerInput::from_interfaces(&[tcn_only]), &legacy);
    assert_eq!(entry(&planned, "STP-001")?.coverage, CoverageStatus::Tested);
    let expected_root = entry(&planned, "STP-002")?;
    assert!(expected_root.applicable && expected_root.coverage == CoverageStatus::NotTested);
    assert_eq!(
        expected_root.missing_requirements,
        ["a root-bearing STP advertisement"]
    );

    let expected = bridge();
    let policy = v2_policy(
        [(
            "access",
            SegmentExpectations {
                expected_stp_bridge: Some(expected.clone()),
                ..SegmentExpectations::default()
            },
        )],
        [(0, "access"), (1, "access")],
    );
    policy.validate()?;

    let mut second_tcn = interface(1);
    second_tcn.stp_frames = 1;
    let partial = plan_passive(
        &PlannerInput::from_interfaces(&[root_interface(0, expected.clone(), 1), second_tcn]),
        &policy,
    );
    let partial_root = entry(&partial, "STP-002")?;
    assert!(partial_root.applicable && partial_root.coverage == CoverageStatus::NotTested);
    assert_eq!(
        partial_root.missing_requirements,
        ["a root-bearing STP advertisement from every matched source"]
    );

    let complete = plan_passive(
        &PlannerInput::from_interfaces(&[
            root_interface(0, expected.clone(), 1),
            root_interface(1, expected, 2),
        ]),
        &policy,
    );
    assert_eq!(
        entry(&complete, "STP-002")?.coverage,
        CoverageStatus::Tested
    );
    Ok(())
}
