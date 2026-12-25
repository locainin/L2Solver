use wifi_discovery::{
    AccessPoint, ObservationStatus, SecurityMode, Survey, SurveyLimits, WirelessInput,
};

use super::common::{AP, TestResult, context, first_ap, obs_ie, survey_one};
use super::frames::{
    beacon_frame, beacon_with_ssid, rsn_profile, rsn_psk, rsn_sae_only, rsn_transition, wpa,
};

fn with_group_mgmt(mut element: Vec<u8>, selector: u8) -> Vec<u8> {
    if let Some(length) = element.get_mut(1) {
        *length = length.saturating_add(6);
    }
    element.extend_from_slice(&[0, 0, 0x00, 0x0f, 0xac, selector]);
    element
}

fn sec_beacon(elements: &[u8]) -> Vec<u8> {
    beacon_frame(AP, b"Corp", 0x0010, Some(6), elements)
}

fn observe_sec(elements: &[u8]) -> TestResult<Survey> {
    survey_one(&sec_beacon(elements), 1, ObservationStatus::Observed)
}

#[test]
fn suite_classification_and_completeness_matrix() -> TestResult {
    for (group, pairwise, akms, expected) in [
        (4_u8, &[4_u8][..], &[4_u8][..], SecurityMode::Wpa2Personal),
        (4, &[4], &[4, 8], SecurityMode::Wpa2Wpa3PersonalTransition),
        // 802.11w SHA-256 AKMs, SAE-EXT-KEY, and NoGroupAddressedTraffic group cipher
        (4, &[4], &[5], SecurityMode::Wpa2Enterprise),
        (4, &[4], &[1, 5], SecurityMode::Wpa2Enterprise),
        (4, &[4], &[6], SecurityMode::Wpa2Personal),
        (4, &[4], &[6, 8], SecurityMode::Wpa2Wpa3PersonalTransition),
        (4, &[8], &[24], SecurityMode::Wpa3Personal),
        (7, &[4], &[8], SecurityMode::Wpa3Personal),
    ] {
        let s = observe_sec(&rsn_profile(0x00c0, group, pairwise, akms, None))?;
        let ap = first_ap(&s)?;
        assert_eq!((ap.security(), ap.security_complete()), (expected, true));
    }

    // NoGroupAddressedTraffic is invalid in the pairwise cipher slot
    let bad_pairwise = observe_sec(&rsn_profile(0x00c0, 4, &[7], &[8], None))?;
    assert_eq!(
        (
            first_ap(&bad_pairwise)?.security(),
            first_ap(&bad_pairwise)?.security_complete()
        ),
        (SecurityMode::UnknownProtected, false)
    );

    // WEP-in-RSN preserves WEP cipher evidence even though mode is UnknownProtected
    let wep_rsn = observe_sec(&rsn_profile(0, 1, &[4], &[2], None))?;
    assert!(first_ap(&wep_rsn)?.wep());

    let unclassified: &[(u8, &[u8], &[u8])] = &[
        (4, &[4], &[1, 2]),
        (4, &[4], &[8, 99]),
        (1, &[1], &[8]),
        (4, &[99], &[8]),
        (0, &[4], &[8]),
        (4, &[0], &[8]),
        (2, &[2], &[8]),
        (2, &[4], &[8]),
        (4, &[4], &[2, 18]),
        (4, &[4], &[1, 12]),
        (4, &[6], &[8]),
    ];
    for &(group, pairwise, akms) in unclassified {
        let s = observe_sec(&rsn_profile(0x00c0, group, pairwise, akms, None))?;
        let ap = first_ap(&s)?;
        assert_eq!(
            (ap.security(), ap.security_complete()),
            (SecurityMode::UnknownProtected, false)
        );
    }

    for (pairwise, akms) in [
        (&[4, 2, 99][..], &[2, 8][..]),
        (&[4][..], &[2, 8, 1, 99][..]),
    ] {
        let s = observe_sec(&rsn_profile(0x00c0, 4, pairwise, akms, None))?;
        let ap = first_ap(&s)?;
        assert_eq!(
            (ap.security(), ap.security_complete()),
            (SecurityMode::Wpa2Wpa3PersonalTransition, false)
        );
    }

    let invalid_mixed = [wpa(), rsn_profile(0x00c0, 1, &[1], &[8], None)].concat();
    let s = observe_sec(&invalid_mixed)?;
    assert_eq!(
        (first_ap(&s)?.security(), first_ap(&s)?.security_complete()),
        (SecurityMode::WpaMixedLegacy, false)
    );

    let tkip_s = observe_sec(&rsn_profile(0, 2, &[4], &[2], None))?;
    assert!(first_ap(&tkip_s)?.tkip());
    Ok(())
}

#[test]
fn modes_and_weakest_pmf_matrix() -> TestResult {
    let wps = vec![221, 4, 0x00, 0x50, 0xf2, 4];
    let cases = [
        (
            3_u8,
            b"Open".as_slice(),
            0_u16,
            wps,
            SecurityMode::Open,
            [true, false, false, false],
        ),
        (4, b"Wep", 0x0010, vec![], SecurityMode::Wep, [false; 4]),
        (
            5,
            b"Legacy",
            0x0010,
            wpa(),
            SecurityMode::WpaLegacy,
            [false; 4],
        ),
        (
            6,
            b"Mixed",
            0x0010,
            [wpa(), rsn_transition()].concat(),
            SecurityMode::WpaMixedLegacy,
            [false; 4],
        ),
        (
            7,
            b"Psk",
            0x0010,
            rsn_psk(0, false),
            SecurityMode::Wpa2Personal,
            [false; 4],
        ),
        (
            8,
            b"Capable",
            0x0010,
            rsn_psk(0x0080, false),
            SecurityMode::Wpa2Personal,
            [false, true, false, false],
        ),
        (
            9,
            b"Sae",
            0x0010,
            rsn_sae_only(0x00c0),
            SecurityMode::Wpa3Personal,
            [false, true, true, false],
        ),
    ];
    let mut survey = Survey::new(SurveyLimits::default())?;
    for (idx, (id, ssid, cap, ie, ..)) in cases.iter().enumerate() {
        let f = beacon_frame([2, 0, 0, 0, 0, *id], ssid, *cap, Some(1), ie);
        obs_ie(
            &mut survey,
            &f,
            41 + u64::try_from(idx)?,
            ObservationStatus::Observed,
        );
    }
    let points: Vec<_> = survey.access_points().collect();
    assert_eq!(points.len(), cases.len());
    for (ap, (_, _, _, _, mode, flags)) in points.into_iter().zip(&cases) {
        assert_eq!(ap.security(), *mode);
        assert_eq!(
            [ap.wps(), ap.pmf_capable(), ap.pmf_required(), ap.tkip()],
            *flags
        );
    }

    Ok(())
}

#[test]
fn weakest_pmf_and_group_management() -> TestResult {
    for (ie, cap, req) in [
        ([wpa(), rsn_psk(0x00c0, false)].concat(), false, false),
        (
            [rsn_psk(0, false), rsn_sae_only(0x00c0)].concat(),
            false,
            false,
        ),
        (
            [rsn_psk(0x0080, false), rsn_sae_only(0x00c0)].concat(),
            true,
            false,
        ),
        (
            [rsn_psk(0x00c0, false), rsn_sae_only(0x00c0)].concat(),
            true,
            true,
        ),
    ] {
        let s = observe_sec(&ie)?;
        let ap = first_ap(&s)?;
        assert_eq!(
            (ap.security_complete(), ap.pmf_capable(), ap.pmf_required()),
            (true, cap, req)
        );
    }

    let sae = rsn_sae_only(0x00c0);
    let mut gm = Survey::new(SurveyLimits::default())?;
    obs_ie(&mut gm, &sec_beacon(&sae), 1, ObservationStatus::Observed);
    obs_ie(
        &mut gm,
        &sec_beacon(&with_group_mgmt(sae.clone(), 6)),
        2,
        ObservationStatus::Observed,
    );
    assert_eq!(
        (
            first_ap(&gm)?.security_complete(),
            first_ap(&gm)?.security_inconsistent()
        ),
        (true, false)
    );
    obs_ie(
        &mut gm,
        &sec_beacon(&with_group_mgmt(sae.clone(), 99)),
        3,
        ObservationStatus::NonCanonical,
    );
    assert_eq!(
        (
            first_ap(&gm)?.security_complete(),
            first_ap(&gm)?.security_inconsistent()
        ),
        (false, true)
    );

    for (sel, mode, complete) in [
        (2, SecurityMode::UnknownProtected, false),
        (4, SecurityMode::UnknownProtected, false),
        (7, SecurityMode::Wpa3Personal, true),
        (11, SecurityMode::Wpa3Personal, true),
        (12, SecurityMode::Wpa3Personal, true),
        (13, SecurityMode::Wpa3Personal, true),
    ] {
        let s = observe_sec(&with_group_mgmt(sae.clone(), sel))?;
        let ap = first_ap(&s)?;
        assert_eq!((ap.security(), ap.security_complete()), (mode, complete));
    }
    Ok(())
}

#[test]
fn beacon_drift_and_error_persistence() -> TestResult {
    let first = beacon_frame(
        AP,
        b"Corp",
        0x0010,
        Some(6),
        &[vec![221, 4, 0x00, 0x50, 0xf2, 4], rsn_transition()].concat(),
    );
    let second = beacon_frame(AP, b"New", 0x0010, Some(11), &rsn_psk(0, false));
    let mut upd = Survey::new(SurveyLimits::default())?;
    obs_ie(&mut upd, &first, 4, ObservationStatus::Observed);
    obs_ie(&mut upd, &second, 5, ObservationStatus::NonCanonical);
    let ap = first_ap(&upd)?;
    assert_eq!(
        (ap.ssid(), ap.ssid_conflict(), ap.ssid_inconsistent()),
        (Some(b"Corp".as_slice()), Some(b"New".as_slice()), true)
    );
    assert_eq!(
        (ap.channel(), ap.channel_changed(), ap.security()),
        (Some(11), true, SecurityMode::Wpa2Wpa3PersonalTransition)
    );
    assert_eq!(
        (
            ap.wps(),
            ap.pmf_capable(),
            ap.security_complete(),
            ap.security_inconsistent()
        ),
        (true, false, false, true)
    );
    assert_eq!(
        (ap.first_sequence(), ap.last_sequence(), ap.frames()),
        (4, 5, 2)
    );

    let psk0 = sec_beacon(&rsn_psk(0, false));
    let psk_cap = sec_beacon(&rsn_psk(0x0080, false));
    let malformed = sec_beacon(&[48, 1, 1]);
    let mut drift = Survey::new(SurveyLimits::default())?;
    obs_ie(&mut drift, &psk0, 60, ObservationStatus::Observed);
    obs_ie(&mut drift, &psk_cap, 61, ObservationStatus::NonCanonical);
    let ap = first_ap(&drift)?;
    assert_eq!(
        (
            ap.security(),
            ap.security_inconsistent(),
            ap.security_complete(),
            drift.diagnostics().len()
        ),
        (SecurityMode::Wpa2Personal, true, false, 1)
    );

    for seq in [
        [
            (&psk0, ObservationStatus::Observed),
            (&malformed, ObservationStatus::Malformed),
            (&psk_cap, ObservationStatus::NonCanonical),
        ],
        [
            (&malformed, ObservationStatus::Malformed),
            (&psk0, ObservationStatus::Observed),
            (&psk_cap, ObservationStatus::NonCanonical),
        ],
    ] {
        let mut s = Survey::new(SurveyLimits::default())?;
        for (i, (frame, status)) in seq.into_iter().enumerate() {
            obs_ie(&mut s, frame, 64 + u64::try_from(i)?, status);
        }
        let ap = first_ap(&s)?;
        assert_eq!(
            (
                ap.security_inconsistent(),
                ap.security_complete(),
                s.diagnostics().len()
            ),
            (true, false, 2)
        );
    }
    Ok(())
}

#[test]
fn suite_reordering_dedup_and_profile_limits() -> TestResult {
    let mut reord = Survey::new(SurveyLimits::default())?;
    obs_ie(
        &mut reord,
        &beacon_frame(
            AP,
            b"Corp",
            0x00c0,
            Some(6),
            &rsn_profile(0x00c0, 4, &[4, 8], &[2, 8], Some(0x11)),
        ),
        62,
        ObservationStatus::Observed,
    );
    obs_ie(
        &mut reord,
        &beacon_frame(
            AP,
            b"Corp",
            0x00c0,
            Some(6),
            &rsn_profile(0x00c0, 4, &[8, 4], &[8, 2], Some(0xee)),
        ),
        63,
        ObservationStatus::Observed,
    );
    let ap = first_ap(&reord)?;
    assert_eq!(
        (
            ap.security(),
            ap.security_inconsistent(),
            ap.security_complete(),
            reord.diagnostics().len()
        ),
        (SecurityMode::Wpa2Wpa3PersonalTransition, false, true, 0)
    );

    let psk = rsn_psk(0, false);
    let sae = rsn_sae_only(0x00c0);
    let mut dedup = Survey::new(SurveyLimits::default())?;
    obs_ie(
        &mut dedup,
        &beacon_frame(
            [2, 0, 0, 0, 0, 10],
            b"First",
            0x0010,
            Some(6),
            &[psk.clone(), sae.clone()].concat(),
        ),
        64,
        ObservationStatus::Observed,
    );
    obs_ie(
        &mut dedup,
        &beacon_frame(
            [2, 0, 0, 0, 0, 11],
            b"Second",
            0x0010,
            Some(6),
            &[sae, psk.clone()].concat(),
        ),
        65,
        ObservationStatus::Observed,
    );
    let modes: Vec<_> = dedup.access_points().map(AccessPoint::security).collect();
    assert_eq!(modes, vec![SecurityMode::Wpa2Wpa3PersonalTransition; 2]);

    let many_rsn: Vec<u8> = std::iter::repeat_n(psk, 17).flatten().collect();
    let many = survey_one(&sec_beacon(&many_rsn), 70, ObservationStatus::Malformed)?;
    assert_eq!(
        (
            first_ap(&many)?.security(),
            first_ap(&many)?.security_complete(),
            many.diagnostics().len()
        ),
        (SecurityMode::Wpa2Personal, false, 1)
    );

    Ok(())
}

#[test]
fn truncation_max_ssid_and_malformed_rsn() -> TestResult {
    let max_ssid = survey_one(
        &beacon_with_ssid(&[b'A'; 32]),
        51,
        ObservationStatus::Observed,
    )?;
    assert_eq!(first_ap(&max_ssid)?.ssid(), Some([b'A'; 32].as_slice()));

    let mut trunc = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        trunc.observe(
            WirelessInput::Ieee80211(&sec_beacon(&[])),
            context(80).with_capture_truncated(true)
        ),
        ObservationStatus::Incomplete
    );
    assert_eq!(
        (
            first_ap(&trunc)?.security(),
            first_ap(&trunc)?.security_complete(),
            trunc.diagnostics().len()
        ),
        (SecurityMode::Unknown, false, 1)
    );

    let malformed = sec_beacon(&[48, 1, 1]);
    let bad = survey_one(&malformed, 81, ObservationStatus::Malformed)?;
    assert_eq!(
        (
            first_ap(&bad)?.security(),
            first_ap(&bad)?.security_complete()
        ),
        (SecurityMode::Unknown, false)
    );

    let valid = sec_beacon(&rsn_sae_only(0x00c0));
    for pair in [[&valid, &malformed], [&malformed, &valid]] {
        let mut s = Survey::new(SurveyLimits::default())?;
        for (i, frame) in pair.into_iter().enumerate() {
            s.observe(
                WirelessInput::Ieee80211(frame),
                context(90 + u64::try_from(i)?),
            );
        }
        assert_eq!(
            (first_ap(&s)?.security(), first_ap(&s)?.security_complete()),
            (SecurityMode::Wpa3Personal, false)
        );
    }
    Ok(())
}
