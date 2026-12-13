use wifi_audit::{
    CoverageStatus, PmfRequirement, Verdict, WirelessNetworkPolicy, WirelessPolicy, assess,
};
use wifi_discovery::{
    ObservationContext, ObservationStatus, SecurityMode, Survey, SurveyLimits, WirelessInput,
};

use super::support::{
    EXPECTED_AP, TestResult, beacon_raw, observe_frames, passive_status, policy_with, rsn, rsn_sae,
    verdict,
};

fn q_policy() -> TestResult<WirelessPolicy> {
    policy_with(false, PmfRequirement::Required)
}

fn q_beacon(ssid: Option<&[u8]>, channel: Option<u8>, cap: u16, elements: &[u8]) -> Vec<u8> {
    beacon_raw(EXPECTED_AP, ssid, cap, channel, elements)
}

fn rsn_sae_group_mgmt(selector: u8) -> TestResult<Vec<u8>> {
    let mut ie = rsn_sae();
    *ie.get_mut(1).ok_or("missing RSN length")? = 26;
    ie.extend_from_slice(&[0, 0, 0x00, 0x0f, 0xac, selector]);
    Ok(ie)
}

fn radiotap_at(frame: &[u8], frequency: u16) -> Vec<u8> {
    let mut bytes = vec![0_u8, 0, 13, 0, 0x28, 0, 0, 0];
    bytes.extend_from_slice(&frequency.to_le_bytes());
    bytes.extend_from_slice(&0x00a0_u16.to_le_bytes());
    bytes.extend_from_slice(&(-40_i8).to_ne_bytes());
    bytes.extend_from_slice(frame);
    bytes
}

#[test]
fn incomplete_security_and_transition_cases() -> TestResult {
    let pol = q_policy()?;
    let unk = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn(&[8, 99], 0x00c0));
    let res = assess(&observe_frames(&[(1, 10, &unk)])?, &pol, &[])?;
    assert_eq!(
        verdict(&res, "WIFI-SEC-POLICY-001"),
        Some(Verdict::Potential)
    );
    assert!(res.exposure("WIFI-ENC-TRANSITION").is_none());
    assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);

    for (unknown, akms) in [(true, &[2, 8, 1, 99][..]), (false, &[2, 8, 1][..])] {
        let frame = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn(akms, 0x00c0));
        let survey = observe_frames(&[(1, 10, &frame)])?;
        let ap = survey.access_points().next().ok_or("missing AP")?;
        assert!(!ap.security_complete(), "unknown selector: {unknown}");
        if !unknown {
            assert_eq!(ap.security(), SecurityMode::UnknownProtected);
        }
        let res = assess(&survey, &pol, &[])?;
        let count = res
            .exposures()
            .iter()
            .filter(|e| e.id() == "WIFI-ENC-TRANSITION")
            .count();
        assert_eq!(count, 1, "unknown selector: {unknown}");
        assert_eq!(
            res.exposure("WIFI-ENC-TRANSITION")
                .ok_or("missing")?
                .evidence_sequences(),
            &[1]
        );
        assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);
    }

    let trans = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn(&[2, 8], 0x00c0));
    let wep = q_beacon(Some(b"Corp"), Some(36), 0x0010, &[]);
    let mut survey = observe_frames(&[(1, 10, &wep), (2, 10, &trans), (3, 10, &wep)])?;
    assert_eq!(
        survey.access_points().next().ok_or("missing AP")?.frames(),
        3
    );
    let res = assess(&survey, &pol, &[])?;
    assert!(res.exposure("WIFI-ENC-WEP").is_some());
    assert_eq!(
        res.exposure("WIFI-ENC-TRANSITION")
            .ok_or("missing")?
            .evidence_sequences(),
        &[2]
    );
    survey.observe(
        WirelessInput::Ieee80211(&trans),
        ObservationContext::new(4, 10),
    );
    assert_eq!(
        survey.access_points().next().ok_or("missing AP")?.frames(),
        4
    );
    assert_eq!(
        assess(&survey, &pol, &[])?
            .exposure("WIFI-ENC-TRANSITION")
            .ok_or("missing")?
            .evidence_sequences(),
        &[2]
    );

    let psk = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn(&[2], 0x00c0));
    let sae = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn(&[8], 0x00c0));
    let sep = observe_frames(&[(1, 10, &psk), (2, 10, &sae)])?;
    assert_eq!(sep.access_points().next().ok_or("missing AP")?.frames(), 2);
    assert!(
        assess(&sep, &pol, &[])?
            .exposure("WIFI-ENC-TRANSITION")
            .is_none()
    );
    Ok(())
}

#[test]
fn malformed_fragmented_unknown_and_truncated_frames() -> TestResult {
    let pol = q_policy()?;
    let gmgmt = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn_sae_group_mgmt(4)?);
    let res = assess(&observe_frames(&[(1, 10, &gmgmt)])?, &pol, &[])?;
    assert_eq!(
        verdict(&res, "WIFI-SEC-POLICY-001"),
        Some(Verdict::Potential)
    );
    assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);

    let mut frag = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn_sae());
    *frag.first_mut().ok_or("missing subtype")? = 0x50;
    *frag.get_mut(1).ok_or("missing flags")? |= 0x04;
    let mut survey = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        survey.observe(
            WirelessInput::Ieee80211(&frag),
            ObservationContext::new(1, 10)
        ),
        ObservationStatus::Incomplete
    );
    assert_eq!(
        passive_status(&assess(&survey, &pol, &[])?)?,
        CoverageStatus::Incomplete
    );

    let unk = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn(&[99], 0));
    let mut unk_survey = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        unk_survey.observe(
            WirelessInput::Ieee80211(&unk),
            ObservationContext::new(1, 10)
        ),
        ObservationStatus::Observed
    );
    let ap = unk_survey.access_points().next().ok_or("missing AP")?;
    assert_eq!(
        (ap.security(), ap.security_complete()),
        (SecurityMode::UnknownProtected, false)
    );
    let net = WirelessNetworkPolicy::new(b"Corp".to_vec())?
        .with_security_modes(vec![SecurityMode::Wpa3Personal])?
        .with_allowed_channels(vec![1])?;
    let res = assess(&unk_survey, &WirelessPolicy::new(vec![net])?, &[])?;
    assert_eq!(
        verdict(&res, "WIFI-SEC-POLICY-001"),
        Some(Verdict::Potential)
    );
    assert_eq!(
        verdict(&res, "WIFI-CHANNEL-POLICY-001"),
        Some(Verdict::Fail)
    );
    assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);
    Ok(())
}

#[test]
fn malformed_and_truncated_frames_degrade_coverage() -> TestResult {
    let pol = q_policy()?;
    let bad = q_beacon(Some(b"Corp"), Some(36), 0x0010, &[48, 2, 1, 0]);
    let mut bad_survey = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        bad_survey.observe(
            WirelessInput::Ieee80211(&bad),
            ObservationContext::new(1, 10)
        ),
        ObservationStatus::Malformed
    );
    let res = assess(&bad_survey, &pol, &[])?;
    assert!(res.exposure("WIFI-ENC-OPEN").is_none() && res.exposure("WIFI-ENC-WEP").is_none());
    assert_eq!(
        verdict(&res, "WIFI-SEC-UNKNOWN-001"),
        Some(Verdict::Potential)
    );
    assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);

    let good = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn_sae());
    let mixed = observe_frames(&[(1, 10, &good), (2, 20, &bad)])?;
    let ent = WirelessNetworkPolicy::new(b"Corp".to_vec())?
        .with_security_modes(vec![SecurityMode::Wpa2Enterprise])?;
    let res = assess(&mixed, &WirelessPolicy::new(vec![ent])?, &[])?;
    assert_eq!(
        verdict(&res, "WIFI-SEC-POLICY-001"),
        Some(Verdict::Potential)
    );

    let mut trunc_survey = Survey::new(SurveyLimits::default())?;
    let open = q_beacon(Some(b"Corp"), Some(36), 0, &[]);
    assert_eq!(
        trunc_survey.observe(
            WirelessInput::Ieee80211(&open),
            ObservationContext::new(1, 10).with_capture_truncated(true),
        ),
        ObservationStatus::Incomplete
    );
    assert_eq!(
        passive_status(&assess(&trunc_survey, &WirelessPolicy::default(), &[])?)?,
        CoverageStatus::Incomplete
    );
    Ok(())
}

#[test]
fn missing_identity_and_channel_drift_or_contradiction() -> TestResult {
    let pol = q_policy()?;
    for (ssid, ch, expected_id) in [
        (None, Some(36), "WIFI-SSID-HIDDEN-001"),
        (Some(b"Corp".as_slice()), None, "WIFI-CHANNEL-UNKNOWN-001"),
    ] {
        let frame = q_beacon(ssid, ch, 0x0010, &rsn_sae());
        let res = assess(&observe_frames(&[(1, 10, &frame)])?, &pol, &[])?;
        assert_eq!(verdict(&res, expected_id), Some(Verdict::Potential));
        assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);
    }

    let c11 = q_beacon(Some(b"Corp"), Some(11), 0x0010, &rsn_sae());
    let c36 = q_beacon(Some(b"Corp"), Some(36), 0x0010, &rsn_sae());
    let drift = observe_frames(&[(1, 10, &c11), (2, 20, &c36)])?;
    assert_eq!(
        drift
            .access_points()
            .next()
            .ok_or("missing AP")?
            .observed_channels(),
        [11, 36]
    );
    let res = assess(&drift, &pol, &[])?;
    assert_eq!(
        verdict(&res, "WIFI-CHANNEL-POLICY-001"),
        Some(Verdict::Fail)
    );
    assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);

    let conflict = radiotap_at(&c11, 5_180);
    let mut survey = Survey::new(SurveyLimits::default())?;
    survey.observe(
        WirelessInput::Radiotap(&conflict),
        ObservationContext::new(1, 10),
    );
    assert!(
        survey
            .access_points()
            .next()
            .ok_or("missing AP")?
            .channel_inconsistent()
    );
    let res = assess(&survey, &pol, &[])?;
    assert_eq!(
        verdict(&res, "WIFI-CHANNEL-POLICY-001"),
        Some(Verdict::Potential)
    );
    assert_eq!(passive_status(&res)?, CoverageStatus::Incomplete);
    Ok(())
}
