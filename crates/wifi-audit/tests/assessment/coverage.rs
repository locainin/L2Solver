use wifi_audit::{AuditError, CoverageStatus, RiskClass, WirelessPolicy, assess};
use wifi_discovery::{ObservationContext, ObservationStatus, Survey, SurveyLimits, WirelessInput};

use super::support::{EXPECTED_AP, TestResult, assess_frame, beacon, passive_status};

#[test]
fn compliant_and_empty_survey_coverage() -> TestResult {
    let compliant = assess_frame(&beacon(EXPECTED_AP, true, false), 4)?;
    assert_eq!(compliant.findings(), []);
    assert_eq!(compliant.exposures(), []);

    let empty = assess(
        &Survey::new(SurveyLimits::default())?,
        &WirelessPolicy::default(),
        &[],
    )?;
    let passive = empty
        .coverage("WIFI-PASSIVE-SURVEY")
        .ok_or("missing passive")?;
    assert_eq!(
        passive.reason(),
        "no access-point advertisement was decoded"
    );
    let chan = empty
        .coverage("WIFI-CHANNEL-COVERAGE")
        .ok_or("missing channel")?;
    assert_eq!(chan.status(), CoverageStatus::NotTested);
    assert!(chan.reason().contains("schedule"));
    Ok(())
}

#[test]
fn active_catalog_and_radio_coverage_limits() -> TestResult {
    let catalog = wifi_audit::active_catalog();
    let first = catalog.first().ok_or("empty active catalog")?;
    assert_eq!(
        (
            first.id(),
            first.risk(),
            first.requires_transmit(),
            first.required_agents(),
            first.packet_budget(),
            first.duration_ms(),
        ),
        ("WIFI-ASSOC-001", RiskClass::Stateful, true, 1, 24, 15_000)
    );
    assert_eq!(catalog.get(1).ok_or("missing second")?.required_agents(), 2);
    for check in catalog {
        assert!(check.requires_transmit() || check.required_agents() > 0);
        assert!(check.packet_budget() > 0 && check.duration_ms() > 0);
    }

    let mut survey = Survey::new(SurveyLimits::new(1, 1, 1, 300)?)?;
    let mut coverage = Vec::new();
    for radio in 0_u16..=256 {
        survey.record_radio_schedule(radio, 1)?;
        coverage.push(survey.channel_coverage(radio)?);
    }
    let prefix = coverage.get(..256).ok_or("missing prefix")?;
    assert!(assess(&survey, &WirelessPolicy::default(), prefix).is_ok());
    assert!(matches!(
        assess(&survey, &WirelessPolicy::default(), &coverage),
        Err(AuditError::AssessmentLimit {
            field: "radio coverage",
            count: 257,
            maximum: 256
        })
    ));
    Ok(())
}

#[test]
fn radio_dwell_and_protected_frame_coverage() -> TestResult {
    let cases = [
        (0, Some(0), CoverageStatus::NotTested, Some("zero")),
        (1_000, None, CoverageStatus::NotTested, None),
        (1_000, Some(1_000), CoverageStatus::Tested, None),
    ];
    for (scheduled, dwell, expected, reason_needle) in cases {
        let mut survey = Survey::new(SurveyLimits::default())?;
        survey.record_radio_schedule(0, scheduled)?;
        if let Some(ns) = dwell {
            survey.record_channel_dwell(0, 2_412, ns)?;
        }
        let channel = survey.channel_coverage(0)?;
        let assessment = assess(&survey, &WirelessPolicy::default(), &[channel])?;
        let cov = assessment
            .coverage("WIFI-CHANNEL-COVERAGE")
            .ok_or("missing channel coverage")?;
        assert_eq!(cov.status(), expected);
        if let Some(needle) = reason_needle {
            assert!(cov.reason().contains(needle));
        }
    }

    let mut survey = Survey::new(SurveyLimits::default())?;
    let mut frame = beacon(EXPECTED_AP, true, false);
    *frame.get_mut(1).ok_or("missing flags")? |= 0x40;
    assert_eq!(
        survey.observe(
            WirelessInput::Ieee80211(&frame),
            ObservationContext::new(5, 1_000)
        ),
        ObservationStatus::Protected
    );
    assert_eq!(survey.diagnostics(), []);
    let assessment = assess(&survey, &WirelessPolicy::default(), &[])?;
    assert_eq!(passive_status(&assessment)?, CoverageStatus::Incomplete);
    assert!(
        assessment
            .coverage("WIFI-PASSIVE-SURVEY")
            .ok_or("missing")?
            .reason()
            .contains("incomplete")
    );
    Ok(())
}
