use std::error::Error;

use wifi_audit::{
    ActiveCheckObservation, ActiveCheckObservationInput, ActiveCheckOutcome, AuditError,
    CoverageStatus, Severity, Verdict, WirelessPolicy, active_descriptor, assess,
    assess_with_active,
};
use wifi_core::MacAddress;
use wifi_discovery::{Survey, SurveyLimits};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn make_observation(
    check_id: &str,
    outcome: ActiveCheckOutcome,
    packets_sent: u16,
    duration_ms: u32,
    participating_agents: u8,
    observation_complete: bool,
) -> Result<ActiveCheckObservation, AuditError> {
    ActiveCheckObservation::new(ActiveCheckObservationInput {
        check_id: check_id.to_owned(),
        outcome,
        packets_sent,
        duration_ms,
        participating_agents,
        observation_complete,
        summary: format!("active check {check_id}"),
        observed: format!("observed outcome {outcome:?}"),
    })
}

#[test]
fn validation_rejects_unknown_over_budget_under_agent_and_empty_details() -> TestResult {
    assert_eq!(
        make_observation(
            "WIFI-DOES-NOT-EXIST",
            ActiveCheckOutcome::Pass,
            1,
            100,
            2,
            true
        ),
        Err(AuditError::UnknownActiveCheck(
            "WIFI-DOES-NOT-EXIST".to_owned()
        ))
    );

    let iso = active_descriptor("WIFI-CLIENT-ISOLATION").ok_or("missing descriptor")?;
    assert_eq!(
        make_observation(
            iso.id(),
            ActiveCheckOutcome::Pass,
            iso.packet_budget() + 1,
            100,
            iso.required_agents(),
            true
        ),
        Err(AuditError::ActiveBudgetExceeded {
            check: "WIFI-CLIENT-ISOLATION",
            field: "packets",
            actual: u64::from(iso.packet_budget() + 1),
            limit: u64::from(iso.packet_budget()),
        })
    );
    assert_eq!(
        make_observation(
            iso.id(),
            ActiveCheckOutcome::Pass,
            1,
            iso.duration_ms() + 1,
            iso.required_agents(),
            true
        ),
        Err(AuditError::ActiveBudgetExceeded {
            check: "WIFI-CLIENT-ISOLATION",
            field: "duration_ms",
            actual: u64::from(iso.duration_ms() + 1),
            limit: u64::from(iso.duration_ms()),
        })
    );
    assert_eq!(
        make_observation(
            iso.id(),
            ActiveCheckOutcome::Pass,
            1,
            100,
            iso.required_agents() - 1,
            true
        ),
        Err(AuditError::InsufficientActiveAgents {
            check: "WIFI-CLIENT-ISOLATION",
            actual: 1,
            required: 2,
        })
    );
    assert!(matches!(
        ActiveCheckObservation::new(ActiveCheckObservationInput {
            check_id: iso.id().to_owned(),
            outcome: ActiveCheckOutcome::Pass,
            packets_sent: 1,
            duration_ms: 100,
            participating_agents: 2,
            observation_complete: true,
            summary: "   ".to_owned(),
            observed: "clean".to_owned(),
        }),
        Err(AuditError::InvalidActiveObservation(_))
    ));
    Ok(())
}

#[test]
fn assess_with_active_records_pass_fail_incomplete_and_rejects_duplicates() -> TestResult {
    let survey = Survey::new(SurveyLimits::default())?;
    let policy = WirelessPolicy::default();
    let target = MacAddress::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);

    let pass = make_observation(
        "WIFI-CLIENT-ISOLATION",
        ActiveCheckOutcome::Pass,
        4,
        250,
        2,
        true,
    )?
    .with_target_bssid(target);
    let fail = make_observation(
        "WIFI-SSID-SEGMENTATION",
        ActiveCheckOutcome::Fail,
        3,
        500,
        2,
        true,
    )?
    .with_target_bssid(target)
    .with_severity(Severity::Critical)
    .with_evidence_sequences(vec![10, 11])?;
    let partial = make_observation(
        "WIFI-PMF-ENFORCEMENT",
        ActiveCheckOutcome::Inconclusive,
        2,
        150,
        1,
        false,
    )?
    .with_target_bssid(target);

    let assessment = assess_with_active(&survey, &[], &policy, &[pass.clone(), fail, partial])?;

    let pass_cov = assessment
        .coverage("WIFI-CLIENT-ISOLATION")
        .ok_or("missing pass coverage")?;
    assert_eq!(pass_cov.status(), CoverageStatus::Tested);
    assert!(pass_cov.reason().contains("passed"));
    assert!(assessment.finding("WIFI-CLIENT-ISOLATION").is_none());

    let fail_cov = assessment
        .coverage("WIFI-SSID-SEGMENTATION")
        .ok_or("missing fail coverage")?;
    assert_eq!(fail_cov.status(), CoverageStatus::Tested);
    let fail_finding = assessment
        .finding("WIFI-SSID-SEGMENTATION")
        .ok_or("missing fail finding")?;
    assert_eq!(fail_finding.verdict(), Verdict::Fail);
    assert_eq!(fail_finding.severity(), Severity::Critical);
    assert_eq!(fail_finding.bssid(), target);
    assert_eq!(fail_finding.evidence_sequences(), [10, 11]);

    let partial_cov = assessment
        .coverage("WIFI-PMF-ENFORCEMENT")
        .ok_or("missing partial coverage")?;
    assert_eq!(partial_cov.status(), CoverageStatus::Incomplete);
    let partial_finding = assessment
        .finding("WIFI-PMF-ENFORCEMENT")
        .ok_or("missing partial finding")?;
    assert_eq!(partial_finding.verdict(), Verdict::Potential);

    let unexecuted = assessment
        .coverage("WIFI-ASSOC-001")
        .ok_or("missing unexecuted coverage")?;
    assert_eq!(unexecuted.status(), CoverageStatus::NotTested);

    let duplicate = assess_with_active(&survey, &[], &policy, &[pass.clone(), pass]);
    assert_eq!(
        duplicate,
        Err(AuditError::DuplicateActiveCheck("WIFI-CLIENT-ISOLATION"))
    );

    // Existing passive-only entry point remains unchanged
    let passive_only = assess(&survey, &policy, &[])?;
    assert_eq!(
        passive_only
            .coverage("WIFI-CLIENT-ISOLATION")
            .ok_or("missing passive active entry")?
            .status(),
        CoverageStatus::NotTested
    );
    Ok(())
}

#[test]
fn incomplete_window_downgrades_pass_and_fail_to_incomplete_potential() -> TestResult {
    let survey = Survey::new(SurveyLimits::default())?;
    let policy = WirelessPolicy::default();

    let incomplete_pass = make_observation(
        "WIFI-CLIENT-ISOLATION",
        ActiveCheckOutcome::Pass,
        2,
        100,
        2,
        false,
    )?;
    let incomplete_fail = make_observation(
        "WIFI-GUEST-WIRED-SEG",
        ActiveCheckOutcome::Fail,
        2,
        100,
        2,
        false,
    )?;

    let assessment =
        assess_with_active(&survey, &[], &policy, &[incomplete_pass, incomplete_fail])?;
    for id in ["WIFI-CLIENT-ISOLATION", "WIFI-GUEST-WIRED-SEG"] {
        assert_eq!(
            assessment.coverage(id).ok_or("missing coverage")?.status(),
            CoverageStatus::Incomplete
        );
        assert_eq!(
            assessment.finding(id).ok_or("missing finding")?.verdict(),
            Verdict::Potential
        );
    }
    Ok(())
}

#[test]
fn zero_packets_rejected_for_completed_or_conclusive_transmit_checks() -> TestResult {
    for (outcome, complete) in [
        (ActiveCheckOutcome::Pass, true),
        (ActiveCheckOutcome::Pass, false),
        (ActiveCheckOutcome::Fail, true),
        (ActiveCheckOutcome::Fail, false),
        (ActiveCheckOutcome::Inconclusive, true),
    ] {
        assert!(matches!(
            make_observation("WIFI-CLIENT-ISOLATION", outcome, 0, 100, 2, complete),
            Err(AuditError::InvalidActiveObservation(_))
        ));
    }

    // Explicitly inconclusive incomplete observations remain representable when nothing transmitted
    let unexecuted = make_observation(
        "WIFI-CLIENT-ISOLATION",
        ActiveCheckOutcome::Inconclusive,
        0,
        100,
        2,
        false,
    )?;
    let survey = Survey::new(SurveyLimits::default())?;
    let assessment = assess_with_active(&survey, &[], &WirelessPolicy::default(), &[unexecuted])?;
    assert_eq!(
        assessment
            .coverage("WIFI-CLIENT-ISOLATION")
            .ok_or("missing coverage")?
            .status(),
        CoverageStatus::Incomplete
    );
    assert_eq!(
        assessment
            .finding("WIFI-CLIENT-ISOLATION")
            .ok_or("missing finding")?
            .verdict(),
        Verdict::Potential
    );
    Ok(())
}
