use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    discovery::{
        DCBX_MAX_SENDS, DcbxApplication, DcbxApplicationSelector, DcbxAssessmentStatus, DcbxEts,
        DcbxPfc, DcbxProbe, DcbxProfile, DcbxTsa,
    },
};
use l2_onpath::MacAddress;

use crate::{fixture, support::Link};

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(8), 16, 65_536)?)
}

fn ets() -> Result<DcbxEts, Box<dyn Error>> {
    Ok(DcbxEts::new(
        true,
        false,
        8,
        [0, 1, 2, 3, 4, 5, 6, 7],
        [10, 20, 30, 40, 0, 0, 0, 0],
        [
            DcbxTsa::Strict,
            DcbxTsa::EnhancedTransmissionSelection,
            DcbxTsa::EnhancedTransmissionSelection,
            DcbxTsa::Strict,
            DcbxTsa::Strict,
            DcbxTsa::Strict,
            DcbxTsa::Strict,
            DcbxTsa::VendorSpecific,
        ],
    )?)
}

fn profile(enabled_priorities: u8) -> Result<DcbxProfile, Box<dyn Error>> {
    Ok(DcbxProfile::new(
        b"Audit0",
        12,
        ets()?,
        DcbxPfc::new(true, false, 8, enabled_priorities)?,
        vec![
            DcbxApplication::new(3, DcbxApplicationSelector::EtherType, 0x8906)?,
            DcbxApplication::new(4, DcbxApplicationSelector::TcpOrSctp, 3260)?,
        ],
    )?)
}

#[test]
fn dcbx_probe_encodes_exact_ieee_profiles() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = DcbxProbe::new(source, profile(0x0c)?, 3, limits()?)?;
    assert_eq!(probe.send_count(), 3);
    assert_eq!(probe.interval(), Duration::from_secs(3));

    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.destination, [1, 0x80, 0xc2, 0, 0, 0x0e]);
    assert_eq!(ethernet.source, source.bytes());
    assert_eq!(ethernet.field, l2_core::FrameField::EtherType(0x88cc));
    let decoded = l2_codecs::decode_lldp(ethernet.payload)?;
    assert_eq!(decoded.validity, l2_codecs::Validity::Valid);
    assert_eq!(decoded.ttl_seconds(), Some(12));
    let [chassis, port, _, capabilities, ets, pfc, applications] = decoded.tlvs.as_slice() else {
        return Err("unexpected DCBX TLV sequence".into());
    };
    assert_eq!(chassis.value, &[4, 2, 0, 0, 0, 0, 1]);
    assert_eq!(port.value, b"\x05Audit0");
    assert_eq!(capabilities.value, &[0, 4, 0, 4]);
    assert_eq!(
        ets.value,
        &[
            0, 0x80, 0xc2, 9, 0x80, 0x01, 0x23, 0x45, 0x67, 10, 20, 30, 40, 0, 0, 0, 0, 0, 2, 2, 0,
            0, 0, 0, 0xff,
        ]
    );
    assert_eq!(pfc.value, &[0, 0x80, 0xc2, 11, 0x80, 0x0c]);
    assert_eq!(
        applications.value,
        &[0, 0x80, 0xc2, 12, 0, 0x61, 0x89, 0x06, 0x82, 0x0c, 0xbc]
    );
    Ok(())
}

#[test]
fn dcbx_rejects_unsafe_profiles_and_schedules() -> Result<(), Box<dyn Error>> {
    assert!(
        DcbxEts::new(
            true,
            false,
            2,
            [0, 1, 2, 0, 0, 0, 0, 0],
            [50, 40, 0, 0, 0, 0, 0, 0],
            [DcbxTsa::Strict; 8],
        )
        .is_err()
    );
    assert!(DcbxPfc::new(true, false, 0, 0).is_err());
    assert!(DcbxApplication::new(0, DcbxApplicationSelector::EtherType, 0).is_ok());
    assert!(DcbxApplication::new(0, DcbxApplicationSelector::TcpOrSctp, 0).is_err());
    let application = DcbxApplication::new(3, DcbxApplicationSelector::EtherType, 0x8906)?;
    assert!(
        DcbxProfile::new(
            b"Audit0",
            12,
            ets()?,
            DcbxPfc::new(true, false, 8, 0)?,
            vec![application, application],
        )
        .is_err()
    );
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    for count in [0, 1, DCBX_MAX_SENDS.saturating_add(1)] {
        assert!(DcbxProbe::new(source, profile(0)?, count, limits()?).is_err());
    }
    assert!(
        DcbxProbe::new(
            source,
            profile(0)?,
            3,
            Limits::new(Duration::from_secs(3), 16, 65_536)?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn dcbx_run_distinguishes_matching_and_mismatched_peers() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = DcbxProbe::new(source, profile(0x0c)?, 2, limits()?)?;
    let matching_source = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let matching = DcbxProbe::new(matching_source, profile(0x0c)?, 2, limits()?)?
        .frame()
        .to_vec();
    let mismatched_source = MacAddress::new([2, 0, 0, 0, 0, 3])?;
    let mismatched = DcbxProbe::new(mismatched_source, profile(0x04)?, 2, limits()?)?
        .frame()
        .to_vec();
    let mut ordinary = fixture::lldp(120, 14)?;
    ordinary
        .get_mut(6..12)
        .ok_or("missing fixture source")?
        .copy_from_slice(&[2, 0, 0, 0, 0, 4]);
    let mut link = Link::new(
        vec![
            fixture::event(ordinary)?,
            fixture::event(matching.clone())?,
            // A peer's periodic refresh remains one correlated peer
            fixture::event(matching)?,
            fixture::event(mismatched)?,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DcbxAssessmentStatus::PeerMismatch);
    assert_eq!(report.matched_peers(), 1);
    assert_eq!(report.mismatched_peers(), 1);
    assert_eq!(report.discovery().observations().len(), 4);
    assert_eq!(link.sent.len(), 2);
    let limitation = l2_active::discovery::DcbxReport::limitation();
    assert!(limitation.contains("do not prove") && limitation.contains("QoS"));
    Ok(())
}

#[test]
fn dcbx_matches_peer_with_distinct_port_id_and_ttl_and_ignores_cdp() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = DcbxProbe::new(source, profile(0x0c)?, 2, limits()?)?;
    // Peer advertises identical ETS/PFC/Application config but its own port name and TTL
    let peer_profile = DcbxProfile::new(
        b"Eth1/1",
        20,
        ets()?,
        DcbxPfc::new(true, false, 8, 0x0c)?,
        vec![
            DcbxApplication::new(3, DcbxApplicationSelector::EtherType, 0x8906)?,
            DcbxApplication::new(4, DcbxApplicationSelector::TcpOrSctp, 3260)?,
        ],
    )?;
    let peer = DcbxProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        peer_profile,
        2,
        limits()?,
    )?
    .frame()
    .to_vec();
    let mut link = Link::new(vec![fixture::event(peer)?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DcbxAssessmentStatus::PeerMatched);
    assert_eq!(report.matched_peers(), 1);
    assert_eq!(report.mismatched_peers(), 0);

    // CDP-only traffic must not report LldpActivityObserved
    let mut cdp_link = Link::new(vec![fixture::event(fixture::CDP.to_vec())?], Some(0))?;
    let cdp_report = probe.run(&mut cdp_link, &AtomicBool::new(false))?;
    assert_eq!(cdp_report.status(), DcbxAssessmentStatus::Inconclusive);
    assert!(cdp_report.discovery().observations().is_empty());
    assert_eq!(cdp_report.discovery().unmatched_packets(), 1);

    // Peer using a non-interface-name Port ID subtype (3 = MAC address) must still match QoS posture
    let mut mac_port_peer = DcbxProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 5])?,
        profile(0x0c)?,
        2,
        limits()?,
    )?
    .frame()
    .to_vec();
    let ethernet = l2_core::decode(&mac_port_peer)?;
    let lldp = l2_codecs::decode_lldp(ethernet.payload)?;
    let port_tlv = lldp
        .tlvs
        .iter()
        .find(|tlv| tlv.kind == 2)
        .ok_or("missing port TLV")?;
    // Rewrite subtype byte from 5 (Interface Name) to 3 (MAC Address) over the 6-byte payload "Audit0"
    let subtype_offset = 14 + port_tlv.offset + 2;
    *mac_port_peer
        .get_mut(subtype_offset)
        .ok_or("missing port subtype byte")? = 3;
    let mut mac_port_link = Link::new(vec![fixture::event(mac_port_peer)?], Some(0))?;
    let mac_port_report = probe.run(&mut mac_port_link, &AtomicBool::new(false))?;
    assert_eq!(mac_port_report.status(), DcbxAssessmentStatus::PeerMatched);
    assert_eq!(mac_port_report.matched_peers(), 1);
    Ok(())
}

#[test]
fn dcbx_matches_reordered_peer_applications() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = DcbxProbe::new(source, profile(0x0c)?, 2, limits()?)?;
    // Peer advertising the same Application Priority entries in reverse wire order must still match
    let mut reordered_peer = DcbxProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 6])?,
        profile(0x0c)?,
        2,
        limits()?,
    )?
    .frame()
    .to_vec();
    let app_offset = reordered_peer
        .windows(4)
        .position(|window| window == [0, 0x80, 0xc2, 12])
        .ok_or("missing application TLV")?
        + 5;
    let first_entry: [u8; 3] = reordered_peer
        .get(app_offset..app_offset + 3)
        .ok_or("missing first app entry")?
        .try_into()?;
    let second_entry: [u8; 3] = reordered_peer
        .get(app_offset + 3..app_offset + 6)
        .ok_or("missing second app entry")?
        .try_into()?;
    reordered_peer
        .get_mut(app_offset..app_offset + 3)
        .ok_or("missing first app slot")?
        .copy_from_slice(&second_entry);
    reordered_peer
        .get_mut(app_offset + 3..app_offset + 6)
        .ok_or("missing second app slot")?
        .copy_from_slice(&first_entry);
    let mut reordered_link = Link::new(vec![fixture::event(reordered_peer)?], Some(0))?;
    let reordered_report = probe.run(&mut reordered_link, &AtomicBool::new(false))?;
    assert_eq!(reordered_report.status(), DcbxAssessmentStatus::PeerMatched);
    assert_eq!(reordered_report.matched_peers(), 1);
    assert_eq!(reordered_report.mismatched_peers(), 0);
    Ok(())
}

#[test]
fn dcbx_sticky_mismatch_selectors_malformed_peer_and_error_display() -> Result<(), Box<dyn Error>> {
    let cbs_ets = DcbxEts::new(
        false,
        true,
        4,
        [0, 1, 2, 3, 0, 1, 2, 3],
        [25, 25, 25, 25, 0, 0, 0, 0],
        [
            DcbxTsa::CreditBasedShaper,
            DcbxTsa::EnhancedTransmissionSelection,
            DcbxTsa::Strict,
            DcbxTsa::VendorSpecific,
            DcbxTsa::Strict,
            DcbxTsa::Strict,
            DcbxTsa::Strict,
            DcbxTsa::Strict,
        ],
    )?;
    let custom_profile = DcbxProfile::new(
        b"Eth0",
        4,
        cbs_ets,
        DcbxPfc::new(false, true, 4, 0x05)?,
        vec![
            DcbxApplication::new(2, DcbxApplicationSelector::UdpOrDccp, 4791)?,
            DcbxApplication::new(5, DcbxApplicationSelector::AnyTransportPort, 5000)?,
        ],
    )?;
    let probe = DcbxProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        custom_profile.clone(),
        2,
        limits()?,
    )?;

    // Same peer (same chassis + same port_id) sends a mismatched frame first, then a matching frame
    let peer_mac = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let mismatched_profile = DcbxProfile::new(
        b"Eth0",
        4,
        ets()?,
        DcbxPfc::new(true, false, 8, 0x01)?,
        vec![DcbxApplication::new(
            3,
            DcbxApplicationSelector::EtherType,
            0x8906,
        )?],
    )?;
    let peer_mismatched = DcbxProbe::new(peer_mac, mismatched_profile, 2, limits()?)?
        .frame()
        .to_vec();
    let peer_matching = DcbxProbe::new(peer_mac, custom_profile, 2, limits()?)?
        .frame()
        .to_vec();
    let mut link = Link::new(
        vec![
            fixture::event(peer_mismatched)?,
            fixture::event(peer_matching)?,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), DcbxAssessmentStatus::PeerMismatch);
    assert_eq!(report.mismatched_peers(), 1);
    assert_eq!(report.matched_peers(), 0);
    Ok(())
}

#[test]
fn dcbx_malformed_peer_tsa_falls_back_to_lldp_activity() -> Result<(), Box<dyn Error>> {
    let probe = DcbxProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        DcbxProfile::new(
            b"Eth0",
            4,
            ets()?,
            DcbxPfc::new(true, false, 8, 0x0c)?,
            vec![DcbxApplication::new(
                3,
                DcbxApplicationSelector::EtherType,
                0x8906,
            )?],
        )?,
        2,
        limits()?,
    )?;
    let mut bad_tsa = DcbxProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 3])?,
        profile(0x0c)?,
        2,
        limits()?,
    )?
    .frame()
    .to_vec();
    let ets_pos = bad_tsa
        .windows(4)
        .position(|w| w == [0, 0x80, 0xc2, 9])
        .ok_or("missing ETS TLV")?;
    *bad_tsa.get_mut(ets_pos + 17).ok_or("tsa slot")? = 7;
    let mut bad_link = Link::new(vec![fixture::event(bad_tsa)?], Some(0))?;
    let bad_report = probe.run(&mut bad_link, &AtomicBool::new(false))?;
    assert_eq!(
        bad_report.status(),
        DcbxAssessmentStatus::LldpActivityObserved
    );
    Ok(())
}

#[test]
fn dcbx_error_display_covers_all_variants() {
    use l2_active::discovery::DcbxError;

    for (error, needle) in [
        (DcbxError::InvalidPort, "ASCII"),
        (DcbxError::InvalidTtl, "TTL"),
        (DcbxError::InvalidEts, "bandwidth"),
        (DcbxError::InvalidPfc, "PFC"),
        (DcbxError::InvalidPriority, "priority"),
        (DcbxError::InvalidApplication, "nonzero"),
        (DcbxError::InvalidApplications, "unique"),
        (DcbxError::InvalidSendCount, "advertisements"),
        (DcbxError::InvalidRefreshWindow, "timeout"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
}
