use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::switching::dtp::{
    DtpAdministrativeStatus, DtpEvidence, DtpMonitor, DtpObservation, DtpOperatingStatus, DtpProbe,
    DtpProfile, DtpTrunkEncapsulation,
};
use l2_core::MacAddress;

use super::fixture;
use crate::support::Link;

#[test]
fn active_probe_sends_three_desirable_advertisements_and_collects_response()
-> Result<(), Box<dyn Error>> {
    let limits = fixture::limits(8, 4096)?;
    let probe = DtpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"PRIVATE-DOMAIN",
        std::time::Duration::from_millis(10),
        limits,
    )?;
    let frame = l2_core::decode(probe.frame())?;
    assert_eq!(frame.destination, [1, 0, 0x0c, 0xcc, 0xcc, 0xcc]);
    assert_eq!(frame.source, [2, 0, 0, 0, 0, 1]);
    let mut link = Link::new(vec![fixture::event(fixture::DTP)?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), 3);
    assert!(link.sent.iter().all(|sent| sent == probe.frame()));
    assert_eq!(report.summary().sent_packets(), 3);
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn active_probe_rejects_sub_millisecond_interval_precision() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    assert!(
        DtpProbe::new(
            source,
            b"LAB",
            std::time::Duration::from_millis(10) + std::time::Duration::from_nanos(1),
            fixture::limits(8, 4096)?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn typed_profile_encodes_selected_valid_dtp_fields() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let sender = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let limits = l2_active::Limits::new(std::time::Duration::from_secs(1), 8, 4096)?;
    let profile = DtpProfile::new(
        b"LAB",
        DtpOperatingStatus::Trunk,
        DtpAdministrativeStatus::Desirable,
        DtpTrunkEncapsulation::Isl,
        DtpTrunkEncapsulation::Dot1q,
        sender,
    )?;
    let probe = DtpProbe::with_profile(
        source,
        profile,
        std::num::NonZeroU8::new(2).ok_or("invalid count")?,
        std::time::Duration::from_millis(100),
        limits,
    )?;
    let mut link = Link::new(vec![fixture::event(probe.frame())?], Some(0))?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    let DtpEvidence::Advertisement(advertisement) = report
        .observations()
        .first()
        .ok_or("missing advertisement")?
        .evidence()
    else {
        return Err("profile did not decode".into());
    };
    assert_eq!(
        advertisement
            .status()
            .map(l2_active::switching::dtp::DtpStatus::raw),
        Some(0x83)
    );
    assert_eq!(
        advertisement
            .trunk_type()
            .map(l2_active::switching::dtp::DtpTrunkType::raw),
        Some(0x45)
    );
    assert_eq!(advertisement.sender_id(), Some(sender.bytes()));
    Ok(())
}

#[test]
fn peer_adaptive_probe_is_finite_and_preserves_desirable_administration()
-> Result<(), Box<dyn Error>> {
    let limits = l2_active::Limits::new(std::time::Duration::from_secs(1), 8, 4096)?;
    let mut link = Link::new(vec![fixture::event(fixture::DTP)?], Some(0))?;
    let report = DtpMonitor::new(limits).run(&mut link, &AtomicBool::new(false))?;
    let DtpEvidence::Advertisement(peer) = report
        .observations()
        .first()
        .ok_or("missing peer")?
        .evidence()
    else {
        return Err("peer did not decode".into());
    };
    let base = DtpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"PRIVATE-DOMAIN",
        std::time::Duration::from_millis(10),
        limits,
    )?;
    let adapted = base.adapt_to_peer(
        peer,
        std::num::NonZeroU8::new(4).ok_or("invalid count")?,
        std::time::Duration::from_millis(100),
    )?;
    assert_eq!(adapted.repetitions().get(), 4);
    let mut replay = Link::new(vec![fixture::event(adapted.frame())?], Some(0))?;
    let decoded = DtpMonitor::new(limits).run(&mut replay, &AtomicBool::new(false))?;
    let DtpEvidence::Advertisement(advertisement) = decoded
        .observations()
        .first()
        .ok_or("missing adapted advertisement")?
        .evidence()
    else {
        return Err("adapted advertisement did not decode".into());
    };
    assert_eq!(
        advertisement
            .status()
            .map(l2_active::switching::dtp::DtpStatus::raw),
        Some(0x83)
    );
    assert_eq!(
        advertisement
            .status()
            .map(l2_active::switching::dtp::DtpStatus::administrative),
        Some(DtpAdministrativeStatus::Desirable)
    );
    Ok(())
}

#[test]
fn scapy_dtp_claims_preserve_exact_values_without_sending() -> Result<(), Box<dyn Error>> {
    let mut link = Link::new(vec![fixture::event(fixture::DTP)?], Some(0))?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    let observation = report.observations().first().ok_or("missing DTP frame")?;
    let DtpEvidence::Advertisement(advert) = observation.evidence() else {
        return Err("DTP claim not decoded".into());
    };
    assert_eq!(advert.source_mac(), [2, 0, 0, 0, 0, 2]);
    assert_eq!(advert.domain(), Some(b"PRIVATE-DOMAIN\0".as_slice()));
    assert_eq!(advert.sender_id(), Some([2, 0, 0, 0, 0, 2]));
    let status = advert.status().ok_or("missing status")?;
    assert_eq!(status.raw(), 0x83);
    assert_eq!(status.operating(), DtpOperatingStatus::Trunk);
    assert_eq!(status.administrative(), DtpAdministrativeStatus::Desirable);
    let trunk_type = advert.trunk_type().ok_or("missing trunk type")?;
    assert_eq!(trunk_type.raw(), 0xa5);
    assert_eq!(trunk_type.operating(), DtpTrunkEncapsulation::Dot1q);
    assert_eq!(trunk_type.administrative(), DtpTrunkEncapsulation::Dot1q);
    assert_eq!(observation.frame().bytes(), fixture::DTP);
    assert!(!report.summary().send_attempted());
    assert_eq!(link.sent, [] as [std::vec::Vec<u8>; 0]);
    let debug = format!("{report:?}");
    assert!(!debug.contains("PRIVATE-DOMAIN"));
    assert!(!debug.contains("PADDING-SECRET"));
    assert!(!debug.contains("80, 82, 73, 86, 65, 84, 69"));
    Ok(())
}

#[test]
fn dtp_rejects_short_duplicate_and_overlong_known_tlvs() -> Result<(), Box<dyn Error>> {
    let cases: &[&[u8]] = &[
        &[1, 0, 2, 0, 4],
        &[1, 0, 2, 0, 6, 0x83],
        &[1, 0, 2, 0, 5, 0x83, 0, 2, 0, 5, 3],
        &[1, 0, 4, 0, 5, 1],
        &[1, 0, 1, 0, 3],
    ];
    let events = cases
        .iter()
        .map(|payload| fixture::frame(0x2004, payload).and_then(|wire| fixture::event(&wire)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut link = Link::new(events, Some(0))?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), cases.len());
    assert!(
        report
            .observations()
            .iter()
            .all(|item| matches!(item.evidence(), DtpEvidence::Malformed(_)))
    );
    Ok(())
}

#[test]
fn dtp_domain_boundaries_and_duplicate_domain_or_trunk_fields_are_checked()
-> Result<(), Box<dyn Error>> {
    fn domain(length: usize) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut payload = vec![1, 0, 1];
        payload.extend_from_slice(&u16::try_from(length + 4)?.to_be_bytes());
        payload.resize(payload.len() + length, b'A');
        fixture::frame(0x2004, &payload)
    }
    let duplicate_domain = fixture::frame(0x2004, &[1, 0, 1, 0, 5, b'A', 0, 1, 0, 5, b'B'])?;
    let duplicate_trunk = fixture::frame(0x2004, &[1, 0, 3, 0, 5, 1, 0, 3, 0, 5, 2])?;
    let frames = [
        domain(1)?,
        domain(33)?,
        domain(0)?,
        domain(34)?,
        duplicate_domain,
        duplicate_trunk,
    ];
    let events = frames
        .iter()
        .map(|frame| fixture::event(frame))
        .collect::<Result<Vec<_>, _>>()?;
    let mut link = Link::new(events, Some(0))?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), frames.len());
    for (index, expected_length) in [(0, 1), (1, 33)] {
        let Some(DtpEvidence::Advertisement(claim)) = report
            .observations()
            .get(index)
            .map(DtpObservation::evidence)
        else {
            return Err("valid DTP domain was rejected".into());
        };
        assert_eq!(claim.domain().map(<[u8]>::len), Some(expected_length));
    }
    assert!(report.observations().iter().skip(2).all(|item| matches!(
        item.evidence(),
        DtpEvidence::Malformed(l2_active::switching::dtp::DtpMalformed::Protocol)
    )));
    Ok(())
}

#[test]
fn dtp_unsupported_versions_and_tlv_limits_are_not_valid_claims() -> Result<(), Box<dyn Error>> {
    let unsupported = fixture::frame(0x2004, &[2, 0, 2, 0, 5, 3])?;
    let mut payload = vec![1];
    for _ in 0..65 {
        payload.extend_from_slice(&[0x12, 0x34, 0, 5, 7]);
    }
    let excessive = fixture::frame(0x2004, &payload)?;
    let mut link = Link::new(
        vec![fixture::event(&unsupported)?, fixture::event(&excessive)?],
        Some(0),
    )?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert!(matches!(
        report.observations().first().map(DtpObservation::evidence),
        Some(DtpEvidence::UnsupportedVersion(2))
    ));
    assert!(matches!(
        report.observations().get(1).map(DtpObservation::evidence),
        Some(DtpEvidence::LimitExceeded)
    ));
    Ok(())
}

#[test]
fn dtp_recognizes_broken_length_and_invalid_sender_without_decoding_them()
-> Result<(), Box<dyn Error>> {
    use l2_active::switching::dtp::DtpMalformed;
    let bad_length = fixture::change(fixture::DTP, 13, 0xff)?;
    let bad_sender = fixture::change(fixture::DTP, 6, 1)?;
    let mut link = Link::new(
        vec![fixture::event(&bad_length)?, fixture::event(&bad_sender)?],
        Some(0),
    )?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert!(matches!(
        report.observations().first().map(DtpObservation::evidence),
        Some(DtpEvidence::Malformed(DtpMalformed::Ethernet))
    ));
    assert!(matches!(
        report.observations().get(1).map(DtpObservation::evidence),
        Some(DtpEvidence::Malformed(DtpMalformed::SourceMac))
    ));
    Ok(())
}

#[test]
fn dtp_does_not_treat_ethernet_padding_as_a_tlv() -> Result<(), Box<dyn Error>> {
    let mut padded = fixture::frame(0x2004, &[1, 0, 2, 0, 5, 0x83])?;
    padded.extend_from_slice(b"not-a-dtp-tlv");
    let mut link = Link::new(vec![fixture::event(&padded)?], Some(0))?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert!(matches!(
        report.observations().first().map(DtpObservation::evidence),
        Some(DtpEvidence::Advertisement(_))
    ));
    Ok(())
}
