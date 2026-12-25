use wifi_discovery::{
    DiagnosticKind, FrequencyBand, ObservationContext, ObservationStatus, Survey, SurveyLimits,
    WirelessInput, band_channel_from_frequency, channel_from_frequency,
};

use super::common::{
    AP, STATION, TestResult, context, first_ap, first_sta, obs_ie, obs_rt, sta_bssid, survey_one,
};
use super::frames::{
    beacon, beacon_frame, frame_header, mgmt_frame, radiotap_at, radiotap_with_flags,
};

#[test]
fn truncated_fcs_fragmented_and_channel_mismatch() -> TestResult {
    let mut input = radiotap_with_flags(&beacon(), 0x10);
    input.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    input.truncate(input.len().checked_sub(4).ok_or("frame too short")?);
    let mut s = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        s.observe(
            WirelessInput::Radiotap(&input),
            context(200).with_capture_truncated(true)
        ),
        ObservationStatus::Incomplete
    );
    let ap = first_ap(&s)?;
    assert_eq!(
        (
            ap.bssid().octets(),
            ap.ssid(),
            ap.channel(),
            ap.frequency_mhz(),
            s.diagnostics().len()
        ),
        (AP, Some(b"Corp".as_slice()), Some(6), Some(2_437), 1)
    );

    for (more_frags, frag_num) in [(true, 0), (false, 1)] {
        let mut frame = beacon();
        *frame.first_mut().ok_or("missing subtype")? = 0x50;
        frame
            .get_mut(4..10)
            .ok_or("missing receiver")?
            .copy_from_slice(&STATION);
        if more_frags {
            *frame.get_mut(1).ok_or("missing flags")? |= 0x04;
        }
        *frame.get_mut(22).ok_or("missing sequence")? = frag_num;
        let s = survey_one(&frame, 1, ObservationStatus::Incomplete)?;
        assert!(!first_ap(&s)?.security_complete());
    }

    let mismatch = radiotap_at(&beacon_frame(AP, b"Corp", 0, None, &[3, 1, 1]), 5_180);
    let mut s = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s, &mismatch, 203, ObservationStatus::NonCanonical);
    let ap = first_ap(&s)?;
    assert_eq!((ap.channel(), ap.frequency_mhz()), (Some(1), Some(5_180)));
    let msg = s
        .diagnostics()
        .first()
        .ok_or("missing diagnostic")?
        .message();
    assert!(msg.contains("advertised channel 1") && msg.contains("radiotap channel 36"));
    Ok(())
}

#[test]
fn management_association_tracking_and_rejection() -> TestResult {
    let accepted = mgmt_frame(1, STATION, AP, AP, &[0x10, 0, 0, 0, 1, 0]);
    let other_ap = [2, 0, 0, 0, 0, 9];

    let mut s = survey_one(&accepted, 201, ObservationStatus::Observed)?;
    let sta = first_sta(&s)?;
    assert_eq!(
        (
            sta.address().octets(),
            sta_bssid(sta),
            sta.association_changed(),
            s.stations().len()
        ),
        (STATION, Some(AP), false, 1)
    );

    let extra = [
        mgmt_frame(11, other_ap, STATION, other_ap, &[0, 0, 1, 0, 0, 0]),
        mgmt_frame(2, other_ap, STATION, other_ap, &[0x10, 0, 1, 0]),
        mgmt_frame(3, STATION, other_ap, other_ap, &[0x10, 0, 1, 0, 0, 0]),
        mgmt_frame(1, STATION, AP, [0xff; 6], &[0x10, 0, 0, 0, 1, 0]),
        mgmt_frame(1, STATION, AP, other_ap, &[0x10, 0, 0, 0, 1, 0]),
        frame_header(0x0108, [0xff; 6], STATION, [0x10; 6], &[]),
    ];
    for (idx, frame) in extra.iter().enumerate() {
        obs_ie(
            &mut s,
            frame,
            202 + u64::try_from(idx)?,
            ObservationStatus::Observed,
        );
        let sta = first_sta(&s)?;
        assert_eq!(
            (sta_bssid(sta), sta.association_changed()),
            (Some(AP), false)
        );
    }

    let mut rej = Survey::new(SurveyLimits::default())?;
    obs_ie(
        &mut rej,
        &mgmt_frame(0, AP, STATION, AP, &[0x10, 0, 1, 0]),
        1,
        ObservationStatus::Observed,
    );
    obs_ie(
        &mut rej,
        &mgmt_frame(1, STATION, AP, AP, &[0x10, 0, 1, 0, 0, 0]),
        2,
        ObservationStatus::Observed,
    );
    assert_eq!(first_sta(&rej)?.associated_bssid(), None);

    let trunc = survey_one(
        &mgmt_frame(1, STATION, AP, AP, &[0x10, 0]),
        1,
        ObservationStatus::Malformed,
    )?;
    assert_eq!(trunc.stations().len(), 0);

    for (seq, frame) in [
        (202, mgmt_frame(12, STATION, AP, AP, &[3, 0])),
        (204, mgmt_frame(11, AP, STATION, AP, &[0, 0, 1, 0, 0, 0])),
    ] {
        let s = survey_one(&frame, seq, ObservationStatus::Observed)?;
        let sta = first_sta(&s)?;
        assert_eq!(
            (
                sta.address().octets(),
                sta.associated_bssid(),
                sta.association_changed(),
                s.stations().len()
            ),
            (STATION, None, false, 1)
        );
    }
    Ok(())
}

#[test]
fn untimed_watermark_group_identities_and_diagnostic_budget() -> TestResult {
    let current = beacon_frame(AP, b"Corp", 0, Some(6), &[]);
    let stale = beacon_frame(AP, b"Corp", 0, Some(11), &[]);
    let mut s = Survey::new(SurveyLimits::default())?;
    assert_eq!(
        s.observe(
            WirelessInput::Ieee80211(&current),
            ObservationContext::new(1, 100)
        ),
        ObservationStatus::Observed
    );
    assert_eq!(
        s.observe(
            WirelessInput::Ieee80211(&current),
            ObservationContext::without_time(2)
        ),
        ObservationStatus::Observed
    );
    assert_eq!(
        s.observe(
            WirelessInput::Ieee80211(&stale),
            ObservationContext::new(3, 99)
        ),
        ObservationStatus::NonCanonical
    );
    assert_eq!(first_ap(&s)?.channel(), Some(6));
    assert_eq!(
        s.observe(
            WirelessInput::Ieee80211(&stale),
            ObservationContext::new(3, 101)
        ),
        ObservationStatus::Observed
    );

    let from_ds = frame_header(0x0208, [0xff; 6], AP, STATION, &[]);
    assert_eq!(
        survey_one(&from_ds, 1, ObservationStatus::Observed)?
            .stations()
            .len(),
        0
    );

    let grp_beacon = beacon_frame([0xff; 6], b"", 0, None, &[]);
    let grp = survey_one(&grp_beacon, 1, ObservationStatus::NonCanonical)?;
    assert_eq!((grp.access_points().len(), grp.diagnostics().len()), (0, 1));

    let bad_sec = beacon_frame(AP, b"", 0x0010, None, &[48, 1, 1]);
    let mut limited = Survey::new(SurveyLimits::new(1, 1, 1, 1)?)?;
    obs_ie(&mut limited, &bad_sec, 1, ObservationStatus::Malformed);
    obs_ie(
        &mut limited,
        &bad_sec,
        2,
        ObservationStatus::ResourceLimited,
    );
    assert_eq!(
        (limited.inventory_incomplete(), limited.diagnostics().len()),
        (true, 1)
    );
    Ok(())
}

#[test]
fn full_inventory_stations() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::new(1, 2, 1, 1)?)?;
    let high = [2, 0, 0, 0, 0, 9];
    let extra = [2, 0, 0, 0, 0, 5];
    for (seq, address, status) in [
        (1, high, ObservationStatus::Observed),
        (2, STATION, ObservationStatus::Observed),
        (3, extra, ObservationStatus::ResourceLimited),
        (4, high, ObservationStatus::Observed),
    ] {
        obs_ie(
            &mut survey,
            &frame_header(0x0108, AP, address, AP, &[]),
            seq,
            status,
        );
    }
    assert!(survey.inventory_incomplete());
    let rows: Vec<_> = survey
        .stations()
        .map(|s| {
            (
                s.address().octets(),
                s.first_sequence(),
                s.last_sequence(),
                s.frames(),
            )
        })
        .collect();
    assert_eq!(rows, [(STATION, 2, 2, 1), (high, 1, 4, 2)]);
    Ok(())
}

#[test]
fn diagnostic_limit_truncated() -> TestResult {
    let limits = SurveyLimits::new(1, 1, 1, 1)?;
    let frame = frame_header(0x0108, AP, STATION, AP, &[]);
    let mut survey = Survey::new(limits)?;
    obs_ie(&mut survey, &frame, 8, ObservationStatus::Observed);
    obs_ie(&mut survey, &frame, 7, ObservationStatus::NonCanonical);
    assert_eq!(
        survey.observe(
            WirelessInput::Ieee80211(&frame),
            context(9).with_capture_truncated(true)
        ),
        ObservationStatus::ResourceLimited
    );
    assert!(survey.inventory_incomplete());
    let [diagnostic] = survey.diagnostics() else {
        return Err("expected only the original ordering diagnostic".into());
    };
    assert_eq!(
        (diagnostic.sequence(), diagnostic.kind()),
        (7, DiagnosticKind::Capture)
    );
    assert_eq!(diagnostic.message(), "observation order regressed");
    obs_ie(&mut survey, &frame, 10, ObservationStatus::Observed);
    let station = first_sta(&survey)?;
    assert_eq!((station.frames(), station.last_sequence()), (2, 10));

    let mut fresh = Survey::new(limits)?;
    obs_ie(&mut fresh, &frame, 1, ObservationStatus::Observed);
    assert_eq!(first_sta(&fresh)?.frames(), 1);
    assert_eq!(fresh.diagnostics(), []);
    assert!(!fresh.inventory_incomplete());
    Ok(())
}

#[test]
fn ht_operation_channel_band_mapping_and_self_addressed_mgmt() -> TestResult {
    // Frequency-to-band/channel mapping distinguishes bands and rejects invalid 6 GHz channels
    assert_eq!(
        band_channel_from_frequency(2_412),
        Some((FrequencyBand::Ghz2, 1))
    );
    assert_eq!(
        band_channel_from_frequency(2_484),
        Some((FrequencyBand::Ghz2, 14))
    );
    assert_eq!(
        band_channel_from_frequency(5_180),
        Some((FrequencyBand::Ghz5, 36))
    );
    assert_eq!(
        band_channel_from_frequency(5_935),
        Some((FrequencyBand::Ghz6, 2))
    );
    assert_eq!(
        band_channel_from_frequency(5_955),
        Some((FrequencyBand::Ghz6, 1))
    );
    assert_eq!(
        band_channel_from_frequency(5_975),
        Some((FrequencyBand::Ghz6, 5))
    );
    assert_eq!(band_channel_from_frequency(5_960), None);
    assert_eq!(channel_from_frequency(5_960), None);

    // 5 GHz raw 802.11 beacon without DS Parameter Set extracts primary channel from HT Operation (IE 61)
    let mut ht_op = vec![61_u8, 22, 149];
    ht_op.resize(24, 0);
    let beacon_5g = beacon_frame(AP, b"FiveG", 0, None, &ht_op);
    let s = survey_one(&beacon_5g, 1, ObservationStatus::Observed)?;
    assert_eq!(first_ap(&s)?.channel(), Some(149));
    assert_eq!(s.diagnostics(), []);

    // Same channel number (ch 1) across 2.4 GHz (2412) and 6 GHz (5955) flags band drift
    let bare = beacon_frame(AP, b"Dual", 0, None, &[]);
    let mut cross = Survey::new(SurveyLimits::default())?;
    obs_rt(
        &mut cross,
        &radiotap_at(&bare, 2_412),
        1,
        ObservationStatus::Observed,
    );
    obs_rt(
        &mut cross,
        &radiotap_at(&bare, 5_955),
        2,
        ObservationStatus::Observed,
    );
    assert!(first_ap(&cross)?.channel_changed());
    assert_eq!(first_ap(&cross)?.band(), Some(FrequencyBand::Ghz6));

    // 2.4 GHz DS ch 1 inside a 6 GHz (5955 MHz ch 1) radiotap frame is inconsistent
    let ds_ch1 = beacon_frame(AP, b"Dual", 0, Some(1), &[]);
    let mut conflict = Survey::new(SurveyLimits::default())?;
    obs_rt(
        &mut conflict,
        &radiotap_at(&ds_ch1, 5_955),
        1,
        ObservationStatus::NonCanonical,
    );
    assert!(first_ap(&conflict)?.channel_inconsistent());

    // Self-addressed management frame (RA == TA == BSSID) must not record the AP as a station
    let self_auth = mgmt_frame(11, AP, AP, AP, &[0, 0, 1, 0, 0, 0]);
    let s_self = survey_one(&self_auth, 1, ObservationStatus::Unsupported)?;
    assert_eq!(s_self.stations().len(), 0);
    Ok(())
}
