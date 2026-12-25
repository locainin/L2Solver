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
