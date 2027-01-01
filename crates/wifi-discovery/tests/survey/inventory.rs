use wifi_discovery::{
    Diagnostic, ObservationContext, ObservationStatus, SecurityMode, Survey, SurveyLimits,
    WirelessInput,
};

use super::common::{
    AP, STATION, TestResult, context, first_ap, first_sta, obs_ie, obs_rt, sta_bssid, survey_one,
};
use super::frames::{
    beacon, beacon_frame, beacon_with_ssid, frame_header, radiotap, radiotap_at,
    radiotap_with_flags,
};

#[test]
fn beacon_inventory_and_ordering_rules() -> TestResult {
    let mut s = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s, &radiotap(&beacon()), 1, ObservationStatus::Observed);
    let ap = first_ap(&s)?;
    assert_eq!(
        (
            ap.bssid().octets(),
            ap.ssid(),
            ap.channel(),
            ap.frequency_mhz(),
            ap.signal_dbm(),
            ap.security(),
        ),
        (
            AP,
            Some(b"Corp".as_slice()),
            Some(6),
            Some(2_437),
            Some(-40),
            SecurityMode::Wpa2Wpa3PersonalTransition,
        )
    );
    assert_eq!(
        (
            ap.tkip(),
            ap.pmf_capable(),
            ap.wps(),
            ap.pmf_required(),
            ap.first_sequence(),
            ap.last_sequence(),
            ap.frames(),
        ),
        (false, true, true, true, 1, 1, 1)
    );

    let newer = beacon_frame(AP, b"Current", 0, Some(6), &[]);
    let older = beacon_frame(AP, b"Stale", 0, Some(11), &[]);
    let mut ord = Survey::new(SurveyLimits::default())?;
    obs_ie(&mut ord, &newer, 100, ObservationStatus::Observed);
    obs_ie(&mut ord, &older, 1, ObservationStatus::NonCanonical);
    let ap = first_ap(&ord)?;
    assert_eq!(
        (
            ap.ssid(),
            ap.channel(),
            ap.first_sequence(),
            ap.last_sequence(),
            ap.frames()
        ),
        (Some(b"Current".as_slice()), Some(6), 100, 100, 1)
    );
    assert_eq!(ord.diagnostics().len(), 1);

    let mut reg = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        reg.observe(
            WirelessInput::Ieee80211(&newer),
            ObservationContext::new(1, 100)
        ),
        ObservationStatus::Observed
    );
    assert_eq!(
        reg.observe(
            WirelessInput::Ieee80211(&older),
            ObservationContext::new(2, 99)
        ),
        ObservationStatus::NonCanonical
    );
    let ap = first_ap(&reg)?;
    assert_eq!(
        (ap.ssid(), ap.channel(), ap.last_sequence(), ap.frames()),
        (Some(b"Current".as_slice()), Some(6), 1, 1)
    );
    Ok(())
}

#[test]
fn timed_sequence_edge_cases_and_identity_conflict() -> TestResult {
    let f6 = beacon_frame(AP, b"Corp", 0, Some(6), &[]);
    let f11 = beacon_frame(AP, b"Guest", 0, Some(11), &[]);

    let mut zero = Survey::new(SurveyLimits::default())?;
    let ctx0 = ObservationContext::new(0, 100);
    assert_eq!(
        zero.observe(WirelessInput::Ieee80211(&f6), ctx0),
        ObservationStatus::Observed
    );
    assert_eq!(
        zero.observe(WirelessInput::Ieee80211(&f6), ctx0),
        ObservationStatus::Observed
    );
    assert_eq!(
        (zero.access_points().count(), zero.diagnostics().len()),
        (1, 0)
    );

    let mut lower_seq = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        lower_seq.observe(
            WirelessInput::Ieee80211(&f6),
            ObservationContext::new(100, 100)
        ),
        ObservationStatus::Observed
    );
    assert_eq!(
        lower_seq.observe(
            WirelessInput::Ieee80211(&f11),
            ObservationContext::new(1, 101)
        ),
        ObservationStatus::Observed
    );
    let ap = first_ap(&lower_seq)?;
    assert_eq!(
        (
            ap.ssid(),
            ap.ssid_conflict(),
            ap.ssid_inconsistent(),
            ap.channel(),
            ap.channel_changed(),
            ap.last_sequence(),
        ),
        (
            Some(b"Corp".as_slice()),
            Some(b"Guest".as_slice()),
            true,
            Some(11),
            true,
            1
        )
    );
    Ok(())
}

#[test]
fn station_correlation_roaming_and_no_ds() -> TestResult {
    let to_ds = frame_header(0x0108, AP, STATION, [0x10; 6], &[1, 2]);
    let mut s = Survey::new(SurveyLimits::default())?;
    obs_ie(&mut s, &to_ds, 3, ObservationStatus::Observed);
    let sta = first_sta(&s)?;
    assert_eq!(
        (
            sta.address().octets(),
            sta_bssid(sta),
            sta.first_sequence(),
            sta.last_sequence(),
            sta.frames()
        ),
        (STATION, Some(AP), 3, 3, 1)
    );
    obs_ie(&mut s, &to_ds, 4, ObservationStatus::Observed);
    assert_eq!(
        (first_sta(&s)?.last_sequence(), first_sta(&s)?.frames()),
        (4, 2)
    );

    let moved_bssid = [0x02, 0, 0, 0, 0, 9];
    let moved = frame_header(0x0108, moved_bssid, STATION, [0x10; 6], &[1, 2]);
    let probe = frame_header(0x0040, [0xff; 6], STATION, [0xff; 6], &[]);
    let mut roam = Survey::new(SurveyLimits::default())?;
    obs_ie(&mut roam, &to_ds, 12, ObservationStatus::Observed);
    obs_ie(&mut roam, &moved, 13, ObservationStatus::Observed);
    let sta = first_sta(&roam)?;
    assert_eq!(
        (
            sta_bssid(sta),
            sta.association_changed(),
            sta.first_sequence(),
            sta.last_sequence(),
            sta.frames()
        ),
        (Some(moved_bssid), true, 12, 13, 2)
    );
    obs_ie(&mut roam, &probe, 14, ObservationStatus::Observed);
    assert_eq!(
        (
            sta_bssid(first_sta(&roam)?),
            first_sta(&roam)?.association_changed()
        ),
        (Some(moved_bssid), true)
    );

    let no_ds = frame_header(0x0008, [0xff; 6], STATION, AP, &[]);
    let s3 = survey_one(&no_ds, 11, ObservationStatus::Observed)?;
    assert_eq!(sta_bssid(first_sta(&s3)?), Some(AP));
    assert_eq!(s3.access_points().len(), 0);
    Ok(())
}

#[test]
fn data_frames_record_partial_ap_and_preserve_beacon_signal() -> TestResult {
    // Infrastructure data frames without beacons still record the active BSSID as a partial AP
    let data_rt = radiotap_at(
        &frame_header(0x0108, AP, STATION, [0x10; 6], &[1, 2]),
        5_220,
    );
    let mut data_only = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut data_only, &data_rt, 1, ObservationStatus::Observed);
    let ap = first_ap(&data_only)?;
    assert_eq!(ap.bssid().octets(), AP);
    assert_eq!(ap.ssid(), None);
    assert_eq!(ap.channel(), Some(44));
    assert_eq!(ap.frequency_mhz(), Some(5_220));
    assert_eq!(ap.security(), SecurityMode::Unknown);
    assert!(!ap.security_complete());
    // A subsequent beacon upgrades the partial AP with its full SSID and security profile
    obs_rt(
        &mut data_only,
        &radiotap_at(&beacon_frame(AP, b"Office5G", 0, None, &[]), 5_220),
        2,
        ObservationStatus::Observed,
    );
    let upgraded = first_ap(&data_only)?;
    assert_eq!(upgraded.ssid(), Some(&b"Office5G"[..]));
    assert_eq!(upgraded.channel(), Some(44));
    assert!(upgraded.security_complete());
    assert_eq!(upgraded.advertisement_first_sequence(), Some(2));
    assert_eq!(upgraded.advertisement_last_sequence(), Some(2));

    // A station uplink ToDS frame carries the station's RSSI and must not overwrite the AP's signal
    let mut beacon_rt = radiotap_at(&beacon_frame(AP, b"Office5G", 0, None, &[]), 5_220);
    *beacon_rt
        .get_mut(12)
        .ok_or("missing radiotap signal byte")? = (-75_i8).to_ne_bytes()[0];
    let mut uplink_rt = radiotap_at(
        &frame_header(0x0108, AP, STATION, [0x10; 6], &[1, 2]),
        5_220,
    );
    *uplink_rt
        .get_mut(12)
        .ok_or("missing radiotap signal byte")? = (-25_i8).to_ne_bytes()[0];
    let mut sig_survey = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut sig_survey, &beacon_rt, 1, ObservationStatus::Observed);
    obs_rt(&mut sig_survey, &uplink_rt, 2, ObservationStatus::Observed);
    assert_eq!(first_ap(&sig_survey)?.signal_dbm(), Some(-75));
    Ok(())
}

#[test]
fn radiotap_fcs_oversized_ssid_and_inventory_limits() -> TestResult {
    let mut bad_rt = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut bad_rt, &[0, 0, 50, 0], 7, ObservationStatus::Malformed);
    assert_eq!(bad_rt.diagnostics().len(), 1);
    assert_eq!(
        bad_rt.diagnostics().first().map(Diagnostic::sequence),
        Some(7)
    );
    assert_eq!(
        bad_rt.diagnostics().first().map(Diagnostic::message),
        Some("truncated radiotap declared header: need 50 bytes, have 4")
    );

    let mut bad_fcs = Survey::new(SurveyLimits::default())?;
    obs_rt(
        &mut bad_fcs,
        &radiotap_with_flags(&beacon(), 0x40),
        8,
        ObservationStatus::Malformed,
    );
    assert_eq!(
        (bad_fcs.access_points().len(), bad_fcs.diagnostics().len()),
        (0, 1)
    );

    let mut with_fcs = beacon();
    with_fcs.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let mut ok_fcs = Survey::new(SurveyLimits::default())?;
    obs_rt(
        &mut ok_fcs,
        &radiotap_with_flags(&with_fcs, 0x10),
        9,
        ObservationStatus::Observed,
    );
    assert_eq!(
        (ok_fcs.access_points().len(), ok_fcs.diagnostics().len()),
        (1, 0)
    );

    let oversized = survey_one(
        &beacon_with_ssid(&[b'A'; 33]),
        10,
        ObservationStatus::NonCanonical,
    )?;
    let ap = first_ap(&oversized)?;
    assert_eq!(
        (
            ap.bssid().octets(),
            ap.ssid(),
            oversized.diagnostics().len()
        ),
        (AP, None, 1)
    );

    let mut bounded = Survey::new(SurveyLimits::new(1, 4, 4, 4)?)?;
    bounded.observe(WirelessInput::Ieee80211(&beacon()), context(1));
    let mut second = beacon();
    second
        .get_mut(16..22)
        .ok_or("missing BSSID")?
        .copy_from_slice(&[0x02, 0, 0, 0, 0, 9]);
    obs_ie(&mut bounded, &second, 2, ObservationStatus::ResourceLimited);
    assert_eq!(
        (
            bounded.access_points().len(),
            bounded.inventory_incomplete()
        ),
        (1, true)
    );
    Ok(())
}

#[test]
fn untimed_channel_stable() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::default())?;
    let highest = beacon_frame(AP, b"Lab", 0, Some(233), &[]);
    for count in 1..=2 {
        assert_eq!(
            survey.observe(
                WirelessInput::Ieee80211(&highest),
                ObservationContext::without_time(9)
            ),
            ObservationStatus::Observed
        );
        let ap = first_ap(&survey)?;
        assert_eq!(ap.frames(), count);
        assert_eq!(ap.observed_channels(), [233]);
        assert!(!ap.channel_changed());
    }
    let moved = beacon_frame(AP, b"Lab", 0, Some(1), &[]);
    obs_ie(&mut survey, &moved, 10, ObservationStatus::Observed);
    let ap = first_ap(&survey)?;
    assert_eq!(ap.observed_channels(), [1, 233]);
    assert!(ap.channel_changed());
    assert_eq!(ap.channel(), Some(1));
    Ok(())
}
