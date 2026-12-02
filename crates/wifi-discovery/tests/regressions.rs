#[path = "survey/common.rs"]
mod common;
#[path = "regressions/fixtures.rs"]
mod fixtures;

use wifi_discovery::{ObservationStatus, Survey, SurveyLimits, WirelessInput};

use common::{AP, STATION, assert_status, context};
use fixtures::{beacon, beacon_frame, radiotap_at, radiotap_with_flags};

fn management_frame(
    subtype: u16,
    receiver: [u8; 6],
    transmitter: [u8; 6],
    bssid: [u8; 6],
    body: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::from((subtype << 4).to_le_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&receiver);
    frame.extend_from_slice(&transmitter);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(body);
    frame
}

#[test]
fn truncated_fcs_keeps_wire_body() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = radiotap_with_flags(&beacon(), 0x10);
    // The original record carried four FCS octets that snaplen omitted
    input.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let retained_length = input.len().checked_sub(4).ok_or("frame is too short")?;
    input.truncate(retained_length);
    let mut survey = Survey::new(SurveyLimits::default())?;

    let status = survey.observe(
        WirelessInput::Radiotap(&input),
        context(200).with_capture_truncated(true),
    );
    assert_eq!(status, ObservationStatus::Incomplete);

    let access_point = survey
        .access_points()
        .next()
        .ok_or("missing access point")?;
    assert_eq!(access_point.bssid().octets(), AP);
    assert_eq!(access_point.ssid(), Some(b"Corp".as_slice()));
    assert_eq!(access_point.channel(), Some(6));
    assert_eq!(access_point.frequency_mhz(), Some(2_437));
    assert_eq!(survey.diagnostics().len(), 1);
    Ok(())
}

mod management_address_roles {
    use super::*;

    #[test]
    fn association_response_tracks_client_bssid() -> Result<(), Box<dyn std::error::Error>> {
        let frame = management_frame(1, STATION, AP, AP, &[0x10, 0, 0, 0, 1, 0]);
        let mut survey = Survey::new(SurveyLimits::default())?;

        assert_status(
            &mut survey,
            WirelessInput::Ieee80211(&frame),
            201,
            ObservationStatus::Observed,
        );

        let station = survey.stations().next().ok_or("missing station")?;
        assert_eq!(station.address().octets(), STATION);
        assert_eq!(
            station
                .associated_bssid()
                .map(wifi_core::MacAddress::octets),
            Some(AP)
        );
        assert!(!station.association_changed());
        assert_eq!(survey.stations().len(), 1);
        Ok(())
    }

    #[test]
    fn rejected_response_preserves_bssid() -> Result<(), Box<dyn std::error::Error>> {
        let accepted = management_frame(1, STATION, AP, AP, &[0x10, 0, 0, 0, 1, 0]);
        let other_ap = [2, 0, 0, 0, 0, 9];
        let authentication = management_frame(11, other_ap, STATION, other_ap, &[0, 0, 1, 0, 0, 0]);
        let request = management_frame(2, other_ap, STATION, other_ap, &[0x10, 0, 1, 0]);
        let rejected = management_frame(3, STATION, other_ap, other_ap, &[0x10, 0, 1, 0, 0, 0]);
        let mut survey = Survey::new(SurveyLimits::default())?;

        assert_status(
            &mut survey,
            WirelessInput::Ieee80211(&accepted),
            1,
            ObservationStatus::Observed,
        );
        for (sequence, frame) in [(2, authentication), (3, request), (4, rejected)] {
            assert_status(
                &mut survey,
                WirelessInput::Ieee80211(&frame),
                sequence,
                ObservationStatus::Observed,
            );
            let station = survey.stations().next().ok_or("missing station")?;
            assert_eq!(
                station
                    .associated_bssid()
                    .map(wifi_core::MacAddress::octets),
                Some(AP)
            );
            assert!(!station.association_changed());
        }
        Ok(())
    }

    #[test]
    fn rejected_response_unassociated() -> Result<(), Box<dyn std::error::Error>> {
        let request = management_frame(0, AP, STATION, AP, &[0x10, 0, 1, 0]);
        let rejected = management_frame(1, STATION, AP, AP, &[0x10, 0, 1, 0, 0, 0]);
        let mut survey = Survey::new(SurveyLimits::default())?;
        assert_status(
            &mut survey,
            WirelessInput::Ieee80211(&request),
            1,
            ObservationStatus::Observed,
        );
        assert_status(
            &mut survey,
            WirelessInput::Ieee80211(&rejected),
            2,
            ObservationStatus::Observed,
        );
        assert_eq!(
            survey
                .stations()
                .next()
                .ok_or("missing station")?
                .associated_bssid(),
            None
        );
        Ok(())
    }

    #[test]
    fn truncated_response_untracked() -> Result<(), Box<dyn std::error::Error>> {
        let response = management_frame(1, STATION, AP, AP, &[0x10, 0]);
        let mut survey = Survey::new(SurveyLimits::default())?;
        assert_status(
            &mut survey,
            WirelessInput::Ieee80211(&response),
            1,
            ObservationStatus::Malformed,
        );
        assert_eq!(survey.stations().len(), 0);
        Ok(())
    }

    #[test]
    fn invalid_bssid_preserves_association() -> Result<(), Box<dyn std::error::Error>> {
        let accepted = management_frame(1, STATION, AP, AP, &[0x10, 0, 0, 0, 1, 0]);
        let mut survey = Survey::new(SurveyLimits::default())?;

        assert_status(
            &mut survey,
            WirelessInput::Ieee80211(&accepted),
            1,
            ObservationStatus::Observed,
        );
        for (sequence, bssid) in [(2, [0xff; 6]), (3, [2, 0, 0, 0, 0, 9])] {
            let invalid = management_frame(1, STATION, AP, bssid, &[0x10, 0, 0, 0, 1, 0]);
            assert_status(
                &mut survey,
                WirelessInput::Ieee80211(&invalid),
                sequence,
                ObservationStatus::Observed,
            );
        }

        let station = survey.stations().next().ok_or("missing station")?;
        assert_eq!(
            station
                .associated_bssid()
                .map(wifi_core::MacAddress::octets),
            Some(AP)
        );
        assert!(!station.association_changed());
        Ok(())
    }

    #[test]
    fn auth_deauth_do_not_associate() -> Result<(), Box<dyn std::error::Error>> {
        for (sequence, frame) in [
            (202, management_frame(12, STATION, AP, AP, &[3, 0])),
            (
                204,
                management_frame(11, AP, STATION, AP, &[0, 0, 1, 0, 0, 0]),
            ),
        ] {
            let mut survey = Survey::new(SurveyLimits::default())?;
            assert_status(
                &mut survey,
                WirelessInput::Ieee80211(&frame),
                sequence,
                ObservationStatus::Observed,
            );

            let station = survey.stations().next().ok_or("missing station")?;
            assert_eq!(station.address().octets(), STATION);
            assert_eq!(station.associated_bssid(), None);
            assert!(!station.association_changed());
            assert_eq!(survey.stations().len(), 1);
        }
        Ok(())
    }
}

#[test]
fn group_data_bssid_preserves_association() -> Result<(), Box<dyn std::error::Error>> {
    let accepted = management_frame(1, STATION, AP, AP, &[0x10, 0, 0, 0, 1, 0]);
    let mut data = Vec::from(0x0108_u16.to_le_bytes());
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&[0xff; 6]);
    data.extend_from_slice(&STATION);
    data.extend_from_slice(&[0x10; 6]);
    data.extend_from_slice(&[0, 0]);
    let mut survey = Survey::new(SurveyLimits::default())?;

    assert_status(
        &mut survey,
        WirelessInput::Ieee80211(&accepted),
        1,
        ObservationStatus::Observed,
    );
    assert_status(
        &mut survey,
        WirelessInput::Ieee80211(&data),
        2,
        ObservationStatus::Observed,
    );

    let station = survey.stations().next().ok_or("missing station")?;
    assert_eq!(
        station
            .associated_bssid()
            .map(wifi_core::MacAddress::octets),
        Some(AP)
    );
    assert!(!station.association_changed());
    Ok(())
}

#[test]
fn fragmented_advertisement_incomplete() -> Result<(), Box<dyn std::error::Error>> {
    for (more_fragments, fragment_number) in [(true, 0), (false, 1)] {
        let mut frame = beacon();
        *frame.first_mut().ok_or("missing subtype")? = 0x50;
        frame
            .get_mut(4..10)
            .ok_or("missing receiver")?
            .copy_from_slice(&STATION);
        if more_fragments {
            *frame.get_mut(1).ok_or("missing flags")? |= 0x04;
        }
        *frame.get_mut(22).ok_or("missing sequence")? = fragment_number;
        let mut survey = Survey::new(SurveyLimits::default())?;

        assert_status(
            &mut survey,
            WirelessInput::Ieee80211(&frame),
            1,
            ObservationStatus::Incomplete,
        );
        let access_point = survey
            .access_points()
            .next()
            .ok_or("missing access point")?;
        assert!(!access_point.security_complete());
    }
    Ok(())
}

#[test]
fn untimed_clock_watermark() -> Result<(), Box<dyn std::error::Error>> {
    let current = beacon_frame(AP, b"Corp", 0, Some(6), &[]);
    let stale = beacon_frame(AP, b"Corp", 0, Some(11), &[]);
    let mut survey = Survey::new(SurveyLimits::default())?;

    assert_eq!(
        survey.observe(
            WirelessInput::Ieee80211(&current),
            wifi_discovery::ObservationContext::new(1, 100)
        ),
        ObservationStatus::Observed
    );
    assert_eq!(
        survey.observe(
            WirelessInput::Ieee80211(&current),
            wifi_discovery::ObservationContext::without_time(2)
        ),
        ObservationStatus::Observed
    );
    assert_eq!(
        survey.observe(
            WirelessInput::Ieee80211(&stale),
            wifi_discovery::ObservationContext::new(3, 99)
        ),
        ObservationStatus::NonCanonical
    );
    assert_eq!(
        survey
            .access_points()
            .next()
            .ok_or("missing access point")?
            .channel(),
        Some(6)
    );
    assert_eq!(
        survey.observe(
            WirelessInput::Ieee80211(&stale),
            wifi_discovery::ObservationContext::new(3, 101)
        ),
        ObservationStatus::Observed
    );
    Ok(())
}

#[test]
fn channel_mismatch_noncanonical_both_sources() -> Result<(), Box<dyn std::error::Error>> {
    let frame = beacon_frame(AP, b"Corp", 0, None, &[3, 1, 1]);
    let input = radiotap_at(&frame, 5_180);
    let mut survey = Survey::new(SurveyLimits::default())?;

    assert_status(
        &mut survey,
        WirelessInput::Radiotap(&input),
        203,
        ObservationStatus::NonCanonical,
    );

    let access_point = survey
        .access_points()
        .next()
        .ok_or("missing access point")?;
    assert_eq!(access_point.channel(), Some(1));
    assert_eq!(access_point.frequency_mhz(), Some(5_180));
    let diagnostic = survey.diagnostics().first().ok_or("missing diagnostic")?;
    assert!(diagnostic.message().contains("advertised channel 1"));
    assert!(diagnostic.message().contains("radiotap channel 36"));
    Ok(())
}
