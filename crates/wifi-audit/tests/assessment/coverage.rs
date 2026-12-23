use wifi_audit::{AuditError, CoverageStatus, RiskClass, WirelessPolicy, assess};
use wifi_discovery::{ObservationContext, ObservationStatus, Survey, SurveyLimits, WirelessInput};

use super::support::{EXPECTED_AP, TestResult, assess_frame, beacon, passive_status};

#[test]
fn compliant_and_empty_survey_coverage() -> TestResult {
    let compliant = assess_frame(&beacon(EXPECTED_AP, true, false), 4)?;
    assert_eq!(compliant.findings(), []);
    assert_eq!(compliant.exposures(), []);
    let entries = compliant.coverage_entries();
    assert!(entries.is_sorted_by_key(wifi_audit::Coverage::id));
    assert_eq!(entries.len(), wifi_audit::active_catalog().len() + 2);
    for check in wifi_audit::active_catalog() {
        let id = check.id();
        let entry = compliant.coverage(id).ok_or(id)?;
        assert_eq!(entry.status(), CoverageStatus::NotTested, "{id}");
    }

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
fn active_catalog_metadata() -> TestResult {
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
    Ok(())
}

#[test]
fn radio_coverage_limit_preserves_every_entry() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::new(1, 1, 1, 300)?)?;
    let mut coverage = Vec::new();
    for radio in 0_u16..=256 {
        survey.record_radio_schedule(radio, 1)?;
        coverage.push(survey.channel_coverage(radio)?);
    }
    let prefix = coverage.get(..256).ok_or("missing prefix")?;
    let report = assess(&survey, &WirelessPolicy::default(), prefix)?;
    let channels = report
        .coverage("WIFI-CHANNEL-COVERAGE")
        .ok_or("missing channel coverage")?;
    assert_eq!(channels.status(), CoverageStatus::NotTested);
    assert_eq!(channels.reason().matches(": 0 basis points").count(), 256);
    assert!(channels.reason().contains("radio 255: 0 basis points"));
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

#[test]
fn first_nanosecond_of_dwell_completes_mixed_coverage() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::default())?;
    survey.record_radio_schedule(1, 100)?;
    survey.record_radio_schedule(2, 10_001)?;
    survey.record_channel_dwell(1, 2412, 100)?;
    let coverage = [survey.channel_coverage(1)?, survey.channel_coverage(2)?];
    let result = assess(&survey, &WirelessPolicy::default(), &coverage)?;
    let channels = result
        .coverage("WIFI-CHANNEL-COVERAGE")
        .ok_or("missing channel coverage")?;
    assert_eq!(channels.status(), CoverageStatus::Incomplete);
    assert!(channels.reason().contains("radio 1: 10000 basis points"));
    assert!(channels.reason().contains("radio 2: 0 basis points"));

    // Positive dwell can still round down to zero basis points
    survey.record_channel_dwell(2, 5180, 1)?;
    let coverage = [survey.channel_coverage(2)?, survey.channel_coverage(1)?];
    let updated = assess(&survey, &WirelessPolicy::default(), &coverage)?;
    let channels = updated
        .coverage("WIFI-CHANNEL-COVERAGE")
        .ok_or("missing updated coverage")?;
    assert_eq!(channels.status(), CoverageStatus::Tested);
    assert!(channels.reason().contains("radio 2: 0 basis points"));
    Ok(())
}

#[test]
fn inventory_limit_is_visible_in_assessment() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::new(1, 4, 4, 4)?)?;
    for (id, bssid, expected) in [
        (1, EXPECTED_AP, ObservationStatus::Observed),
        (
            2,
            super::support::ROGUE_AP,
            ObservationStatus::ResourceLimited,
        ),
    ] {
        let frame = beacon(bssid, true, false);
        assert_eq!(
            survey.observe(
                WirelessInput::Ieee80211(&frame),
                ObservationContext::without_time(id)
            ),
            expected
        );
    }
    let assessment = assess(&survey, &WirelessPolicy::default(), &[])?;
    let passive = assessment
        .coverage("WIFI-PASSIVE-SURVEY")
        .ok_or("missing passive coverage")?;
    assert_eq!(passive.status(), CoverageStatus::Incomplete);
    assert!(passive.reason().contains("resource limit"));
    Ok(())
}
