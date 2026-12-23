use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    discovery::{
        LLDP_MED_MAX_SENDS, LldpMedApplication, LldpMedAssessmentStatus, LldpMedProbe,
        LldpMedProfile,
    },
};
use l2_onpath::MacAddress;

use crate::{fixture, support::Link};

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(8), 16, 65_536)?)
}

fn profile() -> Result<LldpMedProfile, Box<dyn Error>> {
    Ok(LldpMedProfile::new(
        b"Audit0",
        12,
        LldpMedApplication::Voice,
        true,
        37,
        5,
        46,
    )?)
}

#[test]
fn lldp_med_probe_encodes_typed_voice_policy() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = LldpMedProbe::new(source, profile()?, 3, limits()?)?;
    assert_eq!(probe.send_count(), 3);
    assert_eq!(probe.interval(), Duration::from_secs(3));

    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.destination, [1, 0x80, 0xc2, 0, 0, 0x0e]);
    assert_eq!(ethernet.source, source.bytes());
    assert_eq!(ethernet.field, l2_core::FrameField::EtherType(0x88cc));
    let decoded = l2_codecs::decode_lldp(ethernet.payload)?;
    assert_eq!(decoded.validity, l2_codecs::Validity::Valid);
    assert_eq!(decoded.ttl_seconds(), Some(12));
    let [chassis, port, _, system, med, policy, ..] = decoded.tlvs.as_slice() else {
        return Err("missing LLDP-MED TLVs".into());
    };
    assert_eq!(chassis.value, &[4, 2, 0, 0, 0, 0, 1]);
    assert_eq!(port.value, b"\x05Audit0");
    assert_eq!(system.kind, 7);
    assert_eq!(system.value, &[0, 4, 0, 4]);
    assert_eq!(med.value, &[0, 0x12, 0xbb, 1, 0, 3, 4]);
    assert_eq!(policy.value, &[0, 0x12, 0xbb, 2, 1, 0x40, 0x4b, 0x6e]);
    Ok(())
}

#[test]
fn lldp_med_profile_rejects_unsafe_fields_and_schedules() -> Result<(), Box<dyn Error>> {
    for port in [&b""[..], &b"bad\nport"[..], &[b'x'; 65][..]] {
        assert!(LldpMedProfile::new(port, 12, LldpMedApplication::Voice, true, 37, 5, 46).is_err());
    }
    for (ttl, vlan, priority, dscp) in [
        (0, 37, 5, 46),
        (12, 0, 5, 46),
        (12, 4095, 5, 46),
        (12, 37, 8, 46),
        (12, 37, 5, 64),
    ] {
        assert!(
            LldpMedProfile::new(
                b"Audit0",
                ttl,
                LldpMedApplication::VoiceSignaling,
                true,
                vlan,
                priority,
                dscp,
            )
            .is_err()
        );
    }
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    for count in [0, 1, LLDP_MED_MAX_SENDS.saturating_add(1)] {
        assert!(LldpMedProbe::new(source, profile()?, count, limits()?).is_err());
    }
    assert!(
        LldpMedProbe::new(
            source,
            profile()?,
            3,
            Limits::new(Duration::from_secs(3), 16, 65_536)?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn lldp_med_run_correlates_only_peer_med_capability() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = LldpMedProbe::new(source, profile()?, 2, limits()?)?;
    let mut peer = probe.frame().to_vec();
    peer.get_mut(6..12)
        .ok_or("missing peer source")?
        .copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    let local_echo = probe.frame().to_vec();
    let mut ordinary = fixture::lldp(120, 14)?;
    ordinary
        .get_mut(6..12)
        .ok_or("missing fixture source")?
        .copy_from_slice(&[2, 0, 0, 0, 0, 3]);
    let mut link = Link::new(
        vec![
            fixture::event(local_echo)?,
            fixture::event(ordinary)?,
            fixture::event(peer)?,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), LldpMedAssessmentStatus::PeerMedObserved);
    assert_eq!(report.peer_responses(), 1);
    assert_eq!(report.discovery().observations().len(), 3);
    assert_eq!(link.sent.len(), 2);
    Ok(())
}

#[test]
fn lldp_med_ignores_invalid_sender_mac_while_retaining_malformed_evidence()
-> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = LldpMedProbe::new(source, profile()?, 2, limits()?)?;
    let mut multicast_sender = probe.frame().to_vec();
    multicast_sender
        .get_mut(6..12)
        .ok_or("missing multicast source")?
        .copy_from_slice(&[3, 0, 0, 0, 0, 2]);
    let mut zero_sender = probe.frame().to_vec();
    zero_sender
        .get_mut(6..12)
        .ok_or("missing zero source")?
        .copy_from_slice(&[0; 6]);
    let mut link = Link::new(
        vec![
            fixture::event(multicast_sender)?,
            fixture::event(zero_sender)?,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        report.status(),
        LldpMedAssessmentStatus::LldpActivityObserved
    );
    assert_eq!(report.peer_responses(), 0);
    assert_eq!(report.discovery().observations().len(), 2);

    // CDP-only traffic must not report LldpActivityObserved
    let mut cdp_link = Link::new(vec![fixture::event(fixture::CDP.to_vec())?], Some(0))?;
    let cdp_report = probe.run(&mut cdp_link, &AtomicBool::new(false))?;
    assert_eq!(cdp_report.status(), LldpMedAssessmentStatus::Inconclusive);
    assert!(cdp_report.discovery().observations().is_empty());
    assert_eq!(cdp_report.discovery().unmatched_packets(), 1);
    Ok(())
}

#[test]
fn lldp_med_encodes_untagged_signaling_checks_peer_class_and_errors() -> Result<(), Box<dyn Error>>
{
    use l2_active::discovery::LldpMedError;

    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let untagged = LldpMedProfile::new(
        b"Port 1",
        4,
        LldpMedApplication::VoiceSignaling,
        false,
        1,
        0,
        0,
    )?;
    let probe = LldpMedProbe::new(source, untagged, 2, limits()?)?;
    // TTL=4 -> 4/4 = 1s interval
    assert_eq!(probe.interval(), Duration::from_secs(1));
    let eth = l2_core::decode(probe.frame())?;
    let decoded = l2_codecs::decode_lldp(eth.payload)?;
    let policy = decoded
        .tlvs
        .iter()
        .find(|tlv| tlv.kind == 127 && tlv.value.get(..4) == Some([0, 0x12, 0xbb, 2].as_slice()))
        .ok_or("missing policy TLV")?;
    // VoiceSignaling=2, tagged=false (bit 22=0), vlan=1 (bit 9), prio=0, dscp=0 -> 0x000200
    assert_eq!(policy.value, &[0, 0x12, 0xbb, 2, 2, 0x00, 0x02, 0x00]);

    // Peer MED Capabilities TLV with invalid device class (5) does not count as PeerMedObserved
    let mut bad_class = probe.frame().to_vec();
    bad_class
        .get_mut(6..12)
        .ok_or("peer src")?
        .copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    let cap_pos = bad_class
        .windows(4)
        .position(|w| w == [0, 0x12, 0xbb, 1])
        .ok_or("missing MED cap")?;
    *bad_class.get_mut(cap_pos + 6).ok_or("device class")? = 5;

    let mut link = Link::new(vec![fixture::event(bad_class)?], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        report.status(),
        LldpMedAssessmentStatus::LldpActivityObserved
    );
    assert_eq!(report.peer_responses(), 0);

    for (error, needle) in [
        (LldpMedError::InvalidPort, "ASCII"),
        (LldpMedError::InvalidTtl, "TTL"),
        (LldpMedError::InvalidVlan, "VLAN"),
        (LldpMedError::InvalidPriority, "priority"),
        (LldpMedError::InvalidDscp, "DSCP"),
        (LldpMedError::InvalidSendCount, "advertisements"),
        (LldpMedError::InvalidRefreshWindow, "timeout"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    Ok(())
}
