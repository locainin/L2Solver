use wifi_discovery::{ObservationStatus, SecurityMode, Survey, SurveyLimits};

use super::common::{AP, STATION, TestResult, first_ap, first_sta, obs_ie, obs_rt, survey_one};
use super::frames::{association, beacon_frame, radiotap_at};

#[test]
fn psdu_and_radiotap_wire_cases() -> TestResult {
    let mut valid = vec![0, 0, 9, 0];
    valid.extend_from_slice(&(1_u32 << 26).to_le_bytes());
    valid.push(1);
    let mut s1 = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s1, &valid, 70, ObservationStatus::Observed);
    assert_eq!(s1.diagnostics(), []);

    let mut extra = valid;
    extra.extend_from_slice(&[0x08, 0x00]);
    let mut s2 = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s2, &extra, 71, ObservationStatus::NonCanonical);
    assert_eq!(s2.diagnostics().len(), 1);

    let frame = beacon_frame(AP, b"Corp", 0, None, &[]);
    // Bit 18 is unassigned in the standard radiotap namespace
    let presence = (1_u32 << 3) | (1_u32 << 18);
    let mut unsupported = vec![0, 0, 12, 0];
    unsupported.extend_from_slice(&presence.to_le_bytes());
    unsupported.extend_from_slice(&2_437_u16.to_le_bytes());
    unsupported.extend_from_slice(&0x00a0_u16.to_le_bytes());
    unsupported.extend_from_slice(&frame);
    let mut s3 = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s3, &unsupported, 103, ObservationStatus::NonCanonical);
    assert_eq!((s3.access_points().len(), s3.diagnostics().len()), (1, 1));

    // Multi-antenna radiotap (bit 29 RADIOTAP_NAMESPACE) + RTS retries (bit 16) decodes cleanly
    let word0 = (1_u32 << 3) | (1 << 5) | (1 << 11) | (1 << 16) | (1 << 29) | (1 << 31);
    let word1 = (1_u32 << 5) | (1 << 11);
    // 4B prefix + 8B words + 4B channel + 1B signal + 1B antenna + 1B rts_retries + 2B chain = 21
    let mut multi = vec![0_u8, 0, 21, 0];
    multi.extend_from_slice(&word0.to_le_bytes());
    multi.extend_from_slice(&word1.to_le_bytes());
    multi.extend_from_slice(&5_180_u16.to_le_bytes());
    multi.extend_from_slice(&0x0140_u16.to_le_bytes());
    multi.extend_from_slice(&(-41_i8).to_ne_bytes());
    multi.push(0); // primary antenna
    multi.push(2); // RTS retries
    multi.extend_from_slice(&(-46_i8).to_ne_bytes());
    multi.push(1); // second antenna
    multi.extend_from_slice(&frame);
    let mut s4 = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s4, &multi, 104, ObservationStatus::Observed);
    assert_eq!(s4.diagnostics(), []);
    let ap4 = first_ap(&s4)?;
    assert_eq!((ap4.channel(), ap4.signal_dbm()), (Some(36), Some(-41)));

    // Radiotap DATAPAD (0x20) on 26B QoS Data frame strips 2B padding cleanly
    let mut qos_data = super::frames::frame_header(0x0188, AP, STATION, AP, &[]);
    qos_data.extend_from_slice(&0x0001_u16.to_le_bytes()); // QoS control (header=26B)
    qos_data.extend_from_slice(&[0x00, 0x00, 0xaa, 0xbb]); // 2B datapad + payload
    let datapad_rt = super::frames::radiotap_with_flags(&qos_data, 0x20);
    let mut s5 = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s5, &datapad_rt, 105, ObservationStatus::Observed);
    assert_eq!(s5.diagnostics(), []);
    assert_eq!(first_sta(&s5)?.address().octets(), STATION);
    Ok(())
}

#[test]
fn malformed_protected_and_duplicate_ie_handling() -> TestResult {
    let bad_ie = beacon_frame(AP, b"", 0, None, &[0, 5, b'a']);
    let s = survey_one(&bad_ie, 100, ObservationStatus::Malformed)?;
    let ap = first_ap(&s)?;
    assert_eq!(
        (ap.bssid().octets(), ap.security()),
        (AP, SecurityMode::Unknown)
    );

    let assoc = association();
    let s = survey_one(&assoc, 60, ObservationStatus::Observed)?;
    let sta = first_sta(&s)?;
    assert_eq!(
        (sta.address().octets(), sta.associated_bssid()),
        (STATION, None)
    );

    let mut prot = assoc;
    *prot.get_mut(1).ok_or("missing flags")? |= 0x40;
    let s = survey_one(&prot, 101, ObservationStatus::Protected)?;
    assert_eq!(first_sta(&s)?.address().octets(), STATION);

    let bad_ds = radiotap_at(&beacon_frame(AP, b"Corp", 0, None, &[3, 2, 6, 99]), 2_437);
    let mut s = Survey::new(SurveyLimits::default())?;
    obs_rt(&mut s, &bad_ds, 102, ObservationStatus::NonCanonical);
    assert_eq!(
        (first_ap(&s)?.channel(), s.diagnostics().len()),
        (Some(6), 1)
    );

    let mut dup_ssid = Survey::new(SurveyLimits::default())?;
    obs_ie(
        &mut dup_ssid,
        &beacon_frame(
            [2, 0, 0, 0, 0, 20],
            b"",
            0,
            None,
            &[0, 4, b'C', b'o', b'r', b'p'],
        ),
        104,
        ObservationStatus::NonCanonical,
    );
    obs_ie(
        &mut dup_ssid,
        &beacon_frame([2, 0, 0, 0, 0, 21], b"Corp", 0, None, &[0, 0]),
        105,
        ObservationStatus::NonCanonical,
    );
    assert!(dup_ssid.access_points().all(|ap| ap.ssid().is_none()));

    let mut dup_ds = Survey::new(SurveyLimits::default())?;
    obs_ie(
        &mut dup_ds,
        &beacon_frame([2, 0, 0, 0, 0, 22], b"First", 0, Some(6), &[3, 1, 11]),
        106,
        ObservationStatus::NonCanonical,
    );
    obs_ie(
        &mut dup_ds,
        &beacon_frame([2, 0, 0, 0, 0, 23], b"Second", 0, Some(11), &[3, 1, 6]),
        107,
        ObservationStatus::NonCanonical,
    );
    assert!(dup_ds.access_points().all(|ap| ap.channel().is_none()));
    Ok(())
}
