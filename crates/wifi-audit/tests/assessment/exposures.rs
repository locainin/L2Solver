use wifi_audit::{CoverageStatus, Severity, Verdict, WirelessPolicy, assess};
use wifi_core::MacAddress;

use super::support::{
    EXPECTED_AP, ROGUE_AP, TestResult, assess_frame, beacon, beacon_named, beacon_raw,
    observe_frames, passive_status, rsn_sae, verdict,
};

#[test]
fn open_rogue_and_unlisted_ssid_evidence() -> TestResult {
    let assessment = assess_frame(&beacon(ROGUE_AP, false, true), 9)?;
    let open = assessment.exposure("WIFI-ENC-OPEN").ok_or("missing open")?;
    assert_eq!(
        (
            open.title(),
            open.severity(),
            open.bssid(),
            open.evidence_sequences()
        ),
        (
            "Open wireless network observed",
            Severity::High,
            MacAddress::new(ROGUE_AP),
            [9].as_slice(),
        )
    );
    assert!(assessment.exposure("WIFI-PMF-001").is_none());
    assert!(assessment.exposure("WIFI-WPS-001").is_some());
    assert!(assessment.exposures().len() >= 2);
    assert!(assessment.exposure("missing").is_none());

    let rogue = assessment
        .finding("WIFI-ROGUE-001")
        .ok_or("missing rogue")?;
    assert_eq!(
        (
            rogue.title(),
            rogue.expected(),
            rogue.observed(),
            rogue.bssid(),
            rogue.severity(),
            verdict(&assessment, "WIFI-ROGUE-001"),
            rogue.evidence_sequences(),
        ),
        (
            "SSID observed from an unapproved BSSID",
            "an approved BSSID",
            "BSSID 02:00:00:00:00:09",
            MacAddress::new(ROGUE_AP),
            Severity::Critical,
            Some(Verdict::Potential),
            [9].as_slice(),
        )
    );
    for id in [
        "WIFI-SEC-POLICY-001",
        "WIFI-PMF-POLICY-001",
        "WIFI-WPS-POLICY-001",
    ] {
        assert!(assessment.finding(id).is_some(), "missing {id}");
    }
    assert!(!assessment.findings().is_empty() && !assessment.coverage_entries().is_empty());
    assert!(assessment.finding("missing").is_none());

    let unlisted = assess_frame(&beacon_named(ROGUE_AP, b"Other", false, false), 10)?;
    let finding = unlisted
        .finding("WIFI-SSID-POLICY-001")
        .ok_or("missing unlisted SSID")?;
    assert_eq!(finding.observed(), "SSID Other");
    Ok(())
}

#[test]
fn advertisement_drift_remains_exposed() -> TestResult {
    let first = beacon_raw(EXPECTED_AP, Some(b"Corp"), 0x0010, Some(36), &rsn_sae());
    let changed = beacon_raw(EXPECTED_AP, Some(b"Guest"), 0, Some(11), &[]);
    let survey = observe_frames(&[(1, 1_000, &first), (2, 2_000, &changed)])?;
    let assessment = assess(&survey, &WirelessPolicy::default(), &[])?;
    for id in [
        "WIFI-IDENTITY-DRIFT",
        "WIFI-CHANNEL-DRIFT",
        "WIFI-SECURITY-DRIFT",
    ] {
        assert!(assessment.exposure(id).is_some(), "missing {id}");
    }
    assert_eq!(passive_status(&assessment)?, CoverageStatus::Incomplete);
    Ok(())
}

#[test]
fn tkip_and_wep_in_rsn_exposures_and_ssid_conflict_policy() -> TestResult {
    for selector in [7, 13] {
        let mut raw = rsn_sae();
        *raw.get_mut(selector).ok_or("missing cipher selector")? = 2;
        let frame = super::support::beacon_with(EXPECTED_AP, b"Corp", 0x10, &raw);
        let result = assess_frame(&frame, 17)?;
        let exposure = result
            .exposure("WIFI-ENC-TKIP")
            .ok_or("missing TKIP evidence")?;
        assert_eq!(exposure.severity(), Severity::High);
        assert_eq!(exposure.evidence_sequences(), [17]);
    }

    // WEP-40/WEP-104 group cipher embedded inside an RSN IE still emits WIFI-ENC-WEP
    for wep_selector in [1_u8, 5] {
        let mut raw = rsn_sae();
        *raw.get_mut(7).ok_or("missing group cipher")? = wep_selector;
        let frame = super::support::beacon_with(EXPECTED_AP, b"Corp", 0x10, &raw);
        let result = assess_frame(&frame, 18)?;
        let exposure = result
            .exposure("WIFI-ENC-WEP")
            .ok_or("missing WEP-in-RSN exposure")?;
        assert_eq!(exposure.severity(), Severity::Critical);
    }

    // Conflicting unlisted SSID on an approved BSSID still triggers WIFI-SSID-POLICY-001
    let legit = beacon_raw(EXPECTED_AP, Some(b"Corp"), 0x0010, Some(36), &rsn_sae());
    let rogue_ssid = beacon_raw(
        EXPECTED_AP,
        Some(b"EvilGuest"),
        0x0010,
        Some(36),
        &rsn_sae(),
    );
    let survey = observe_frames(&[(1, 1_000, &legit), (2, 2_000, &rogue_ssid)])?;
    let policy = super::support::policy_with(true, wifi_audit::PmfRequirement::Required)?;
    let assessment = assess(&survey, &policy, &[])?;
    let unlisted = assessment
        .finding("WIFI-SSID-POLICY-001")
        .ok_or("missing ssid_conflict unlisted finding")?;
    assert_eq!(unlisted.verdict(), Verdict::Fail);
    assert_eq!(unlisted.observed(), "SSID EvilGuest");
    Ok(())
}

#[test]
fn surrounding_data_frames_do_not_obscure_beacon_exposure_evidence() -> TestResult {
    // Frame 1: ToDS data on ch 6 (2437 MHz), Frame 2: Open beacon on ch 6, Frame 3: ToDS data on ch 11 (2462 MHz)
    let mut data = vec![0x08, 0x01, 0, 0];
    data.extend_from_slice(&EXPECTED_AP);
    data.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
    data.extend_from_slice(&EXPECTED_AP);
    data.extend_from_slice(&[0, 0, 1, 2]);
    let radiotap = |freq: u16, body: &[u8]| {
        let mut bytes = vec![0_u8, 0, 13, 0, 0x28, 0, 0, 0];
        bytes.extend_from_slice(&freq.to_le_bytes());
        bytes.extend_from_slice(&0x00a0_u16.to_le_bytes());
        bytes.extend_from_slice(&(-50_i8).to_ne_bytes());
        bytes.extend_from_slice(body);
        bytes
    };
    let data_ch6 = radiotap(2_437, &data);
    let open_beacon = radiotap(
        2_437,
        &beacon_raw(EXPECTED_AP, Some(b"Guest"), 0, Some(6), &[]),
    );
    let data_ch11 = radiotap(2_462, &data);

    let mut survey = wifi_discovery::Survey::new(wifi_discovery::SurveyLimits::default())?;
    for (seq, ts, frame) in [
        (1, 1_000, &data_ch6),
        (2, 2_000, &open_beacon),
        (3, 3_000, &data_ch11),
    ] {
        survey.observe(
            wifi_discovery::WirelessInput::Radiotap(frame),
            wifi_discovery::ObservationContext::new(seq, ts),
        );
    }
    let network = wifi_audit::WirelessNetworkPolicy::new(b"Guest".to_vec())?
        .with_allowed_channels(vec![6])?;
    let policy = WirelessPolicy::new(vec![network])?;
    let assessment = assess(&survey, &policy, &[])?;

    // Security exposure cites only the beacon advertisement (frame 2)
    let open = assessment
        .exposure("WIFI-ENC-OPEN")
        .ok_or("missing WIFI-ENC-OPEN exposure")?;
    assert_eq!(open.evidence_sequences(), [2]);
    // Channel drift & channel policy findings include frame 3 where channel 11 was observed
    let drift = assessment
        .exposure("WIFI-CHANNEL-DRIFT")
        .ok_or("missing WIFI-CHANNEL-DRIFT exposure")?;
    assert_eq!(drift.evidence_sequences(), [1, 3]);
    let ch_policy = assessment
        .finding("WIFI-CHANNEL-POLICY-001")
        .ok_or("missing WIFI-CHANNEL-POLICY-001 finding")?;
    assert_eq!(ch_policy.evidence_sequences(), [1, 3]);
    Ok(())
}
