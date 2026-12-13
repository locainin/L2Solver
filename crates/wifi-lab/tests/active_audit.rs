use std::error::Error;

use wifi_audit::{
    ActiveCheckOutcome, CoverageStatus, Severity, Verdict, WirelessPolicy, active_descriptor,
    assess_with_active,
};
use wifi_core::MacAddress;
use wifi_discovery::{Survey, SurveyLimits};
use wifi_lab::{
    ActiveCheckError, ActiveCheckRun, ActiveCheckScenario, ActiveProbe, ActiveProbeExpectation,
    CaptureInput, VirtualAir, VirtualRadio, run_active_check,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const TARGET_BSSID: MacAddress = MacAddress::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
const MS: u64 = 1_000_000;

fn radio_tuned(id: u16, start_ms: u64, end_ms: u64, freq_mhz: u16) -> TestResult<VirtualRadio> {
    let mut radio = VirtualRadio::new(id);
    radio.tune(start_ms * MS, end_ms * MS, freq_mhz)?;
    Ok(radio)
}

fn probe(at_ms: u64, freq_mhz: u16, marker: u8) -> ActiveProbe {
    ActiveProbe::new(
        at_ms * MS,
        freq_mhz,
        CaptureInput::ieee80211([0x08, 0x01, 0x00, marker]),
    )
}

fn three_radio_air() -> TestResult<VirtualAir> {
    // Radio 1 transmits on 2412 MHz; radio 2 shares 2412 MHz; radio 3 is isolated on 2437 MHz
    let mut air = VirtualAir::new();
    air.add_radio(radio_tuned(1, 0, 500, 2_412)?)?;
    air.add_radio(radio_tuned(2, 0, 500, 2_412)?)?;
    air.add_radio(radio_tuned(3, 0, 500, 2_437)?)?;
    Ok(air)
}

fn run_three_check_suite(
    air: &VirtualAir,
) -> TestResult<(ActiveCheckRun, ActiveCheckRun, ActiveCheckRun)> {
    let fail_scenario = ActiveCheckScenario::new(
        "WIFI-CLIENT-ISOLATION",
        TARGET_BSSID,
        1,
        vec![2],
        ActiveProbeExpectation::Blocked,
        vec![probe(100, 2_412, 0x11), probe(200, 2_412, 0x12)],
        "client-to-client wireless frames must be isolated",
    )
    .with_severity(Severity::Critical);
    let fail_run = run_active_check(air, &fail_scenario)?;
    assert_eq!(fail_run.observation().outcome(), ActiveCheckOutcome::Fail);
    assert!(fail_run.observation().observation_complete());
    assert_eq!(fail_run.observer_hits(), 2);
    assert_eq!(fail_run.probe_sequences(), [0, 1]);

    let pass_scenario = ActiveCheckScenario::new(
        "WIFI-SSID-SEGMENTATION",
        TARGET_BSSID,
        1,
        vec![3],
        ActiveProbeExpectation::Blocked,
        vec![probe(150, 2_412, 0x21)],
        "cross-SSID wireless probes must not traverse isolated segments",
    );
    let pass_run = run_active_check(air, &pass_scenario)?;
    assert_eq!(pass_run.observation().outcome(), ActiveCheckOutcome::Pass);
    assert!(pass_run.observation().observation_complete());
    assert_eq!(pass_run.observer_hits(), 0);

    let observed_scenario = ActiveCheckScenario::new(
        "WIFI-PMF-ENFORCEMENT",
        TARGET_BSSID,
        1,
        vec![1],
        ActiveProbeExpectation::Observed,
        vec![probe(250, 2_412, 0x31)],
        "protected management frame enforcement probe observed",
    );
    let observed_run = run_active_check(air, &observed_scenario)?;
    assert_eq!(
        observed_run.observation().outcome(),
        ActiveCheckOutcome::Pass
    );
    assert_eq!(observed_run.observer_hits(), 1);
    Ok((fail_run, pass_run, observed_run))
}

#[test]
fn multi_radio_active_checks_flow_into_wifi_audit_assessment() -> TestResult {
    let air = three_radio_air()?;
    let (fail_run, pass_run, observed_run) = run_three_check_suite(&air)?;

    let mut survey = Survey::new(SurveyLimits::default())?;
    fail_run.capture_report().apply_coverage_to(&mut survey)?;
    let channel_coverage = vec![
        survey.channel_coverage(1)?,
        survey.channel_coverage(2)?,
        survey.channel_coverage(3)?,
    ];
    let assessment = assess_with_active(
        &survey,
        &channel_coverage,
        &WirelessPolicy::default(),
        &[
            fail_run.into_observation(),
            pass_run.into_observation(),
            observed_run.into_observation(),
        ],
    )?;

    assert_eq!(
        assessment
            .coverage("WIFI-CLIENT-ISOLATION")
            .ok_or("missing isolation coverage")?
            .status(),
        CoverageStatus::Tested
    );
    let isolation_finding = assessment
        .finding("WIFI-CLIENT-ISOLATION")
        .ok_or("missing isolation finding")?;
    assert_eq!(isolation_finding.verdict(), Verdict::Fail);
    assert_eq!(isolation_finding.severity(), Severity::Critical);
    assert_eq!(isolation_finding.bssid(), TARGET_BSSID);

    for passed in ["WIFI-SSID-SEGMENTATION", "WIFI-PMF-ENFORCEMENT"] {
        assert_eq!(
            assessment
                .coverage(passed)
                .ok_or("missing passed coverage")?
                .status(),
            CoverageStatus::Tested
        );
        assert!(assessment.finding(passed).is_none());
    }

    assert_eq!(
        assessment
            .coverage("WIFI-ROAM-SEGMENTATION")
            .ok_or("missing unexecuted check")?
            .status(),
        CoverageStatus::NotTested
    );
    Ok(())
}

#[test]
fn untuned_observer_produces_incomplete_observation_and_potential_finding() -> TestResult {
    let mut air = VirtualAir::new();
    air.add_radio(radio_tuned(1, 0, 500, 2_412)?)?;
    // Observer radio 2 is only tuned after the probe window ends
    air.add_radio(radio_tuned(2, 600, 900, 2_437)?)?;

    let scenario = ActiveCheckScenario::new(
        "WIFI-GUEST-WIRED-SEG",
        TARGET_BSSID,
        1,
        vec![2],
        ActiveProbeExpectation::Blocked,
        vec![probe(100, 2_412, 0x41)],
        "guest wireless probes must not reach wired observer",
    );
    let run = run_active_check(&air, &scenario)?;
    assert_eq!(
        run.observation().outcome(),
        ActiveCheckOutcome::Inconclusive
    );
    assert!(!run.observation().observation_complete());

    let survey = Survey::new(SurveyLimits::default())?;
    let assessment = assess_with_active(
        &survey,
        &[],
        &WirelessPolicy::default(),
        &[run.into_observation()],
    )?;
    assert_eq!(
        assessment
            .coverage("WIFI-GUEST-WIRED-SEG")
            .ok_or("missing partial coverage")?
            .status(),
        CoverageStatus::Incomplete
    );
    let finding = assessment
        .finding("WIFI-GUEST-WIRED-SEG")
        .ok_or("missing potential finding")?;
    assert_eq!(finding.verdict(), Verdict::Potential);
    Ok(())
}

#[test]
fn runner_rejects_unknown_checks_radios_and_insufficient_agents() -> TestResult {
    let mut air = VirtualAir::new();
    air.add_radio(radio_tuned(1, 0, 500, 2_412)?)?;
    air.add_radio(radio_tuned(2, 0, 500, 2_412)?)?;

    let unknown = ActiveCheckScenario::new(
        "WIFI-UNKNOWN-999",
        TARGET_BSSID,
        1,
        vec![2],
        ActiveProbeExpectation::Blocked,
        vec![probe(10, 2_412, 1)],
        "unknown check",
    );
    assert_eq!(
        run_active_check(&air, &unknown),
        Err(ActiveCheckError::UnknownCheck(
            "WIFI-UNKNOWN-999".to_owned()
        ))
    );

    let missing_radio = ActiveCheckScenario::new(
        "WIFI-CLIENT-ISOLATION",
        TARGET_BSSID,
        1,
        vec![99],
        ActiveProbeExpectation::Blocked,
        vec![probe(10, 2_412, 1)],
        "missing observer radio",
    );
    assert_eq!(
        run_active_check(&air, &missing_radio),
        Err(ActiveCheckError::UnknownRadio { radio: 99 })
    );

    let under_agent = ActiveCheckScenario::new(
        "WIFI-CLIENT-ISOLATION",
        TARGET_BSSID,
        1,
        vec![1],
        ActiveProbeExpectation::Blocked,
        vec![probe(10, 2_412, 1)],
        "only one distinct radio for two-agent check",
    );
    assert_eq!(
        run_active_check(&air, &under_agent),
        Err(ActiveCheckError::InsufficientAgents {
            check: "WIFI-CLIENT-ISOLATION",
            actual: 1,
            required: 2,
        })
    );
    Ok(())
}

#[test]
fn runner_enforces_empty_packet_and_duration_budgets() -> TestResult {
    let mut air = VirtualAir::new();
    air.add_radio(radio_tuned(1, 0, 500, 2_412)?)?;
    air.add_radio(radio_tuned(2, 0, 500, 2_412)?)?;

    let empty = ActiveCheckScenario::new(
        "WIFI-CLIENT-ISOLATION",
        TARGET_BSSID,
        1,
        vec![2],
        ActiveProbeExpectation::Blocked,
        Vec::new(),
        "no probes scheduled",
    );
    assert_eq!(
        run_active_check(&air, &empty),
        Err(ActiveCheckError::EmptyProbes {
            check: "WIFI-CLIENT-ISOLATION",
        })
    );

    let iso = active_descriptor("WIFI-CLIENT-ISOLATION").ok_or("missing descriptor")?;
    let too_many_probes: Vec<_> = (0..=usize::from(iso.packet_budget()))
        .map(|idx| probe(u64::try_from(idx + 1).unwrap_or(1), 2_412, 0xaa))
        .collect();
    let over_packets = ActiveCheckScenario::new(
        iso.id(),
        TARGET_BSSID,
        1,
        vec![2],
        ActiveProbeExpectation::Blocked,
        too_many_probes,
        "exceeds packet budget",
    );
    assert_eq!(
        run_active_check(&air, &over_packets),
        Err(ActiveCheckError::PacketBudgetExceeded {
            check: "WIFI-CLIENT-ISOLATION",
            attempted: usize::from(iso.packet_budget()) + 1,
            limit: iso.packet_budget(),
        })
    );

    let mut long_air = VirtualAir::new();
    let over_ms = u64::from(iso.duration_ms()) + 50;
    long_air.add_radio(radio_tuned(1, 0, over_ms, 2_412)?)?;
    long_air.add_radio(radio_tuned(2, 0, over_ms, 2_412)?)?;
    let over_duration = ActiveCheckScenario::new(
        iso.id(),
        TARGET_BSSID,
        1,
        vec![2],
        ActiveProbeExpectation::Blocked,
        vec![probe(10, 2_412, 1)],
        "exceeds duration budget",
    );
    assert_eq!(
        run_active_check(&long_air, &over_duration),
        Err(ActiveCheckError::DurationBudgetExceeded {
            check: "WIFI-CLIENT-ISOLATION",
            actual_ms: over_ms,
            limit_ms: iso.duration_ms(),
        })
    );
    Ok(())
}

#[test]
fn duplicate_observations_of_one_probe_do_not_mask_missing_second_probe() -> TestResult {
    // Radio 1 is tuned to 2437 MHz (captures probe 2 so global loss stays 0)
    // Observer radios 2 and 3 are both tuned to 2412 MHz (both capture probe 1, neither sees probe 2)
    let mut air = VirtualAir::new();
    air.add_radio(radio_tuned(1, 0, 500, 2_437)?)?;
    air.add_radio(radio_tuned(2, 0, 500, 2_412)?)?;
    air.add_radio(radio_tuned(3, 0, 500, 2_412)?)?;

    let scenario = ActiveCheckScenario::new(
        "WIFI-ROAM-SEGMENTATION",
        TARGET_BSSID,
        1,
        vec![2, 3],
        ActiveProbeExpectation::Observed,
        vec![probe(100, 2_412, 0x51), probe(200, 2_437, 0x52)],
        "every expected probe sequence must be observed by observer radios",
    );
    let run = run_active_check(&air, &scenario)?;
    assert_eq!(run.observer_hits(), 2);
    assert!(run.observation().observation_complete());
    assert_eq!(run.observation().outcome(), ActiveCheckOutcome::Fail);
    assert!(
        run.observation()
            .observed()
            .contains("1 of 2 distinct probe(s)"),
        "unexpected detail: {}",
        run.observation().observed()
    );
    Ok(())
}
