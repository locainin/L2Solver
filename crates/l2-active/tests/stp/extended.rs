use std::{
    error::Error,
    num::{NonZeroU8, NonZeroU16},
    sync::atomic::AtomicBool,
    time::Duration,
};

use l2_active::{
    Limits,
    stp::{ExtendedStpError, MstpProbe, PvstProbe},
};
use l2_onpath::MacAddress;

use crate::support;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(2), 32, 65_536)?)
}

fn mac(last: u8) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

#[test]
fn mstp_encodes_complete_cist_region_and_correlates_peer() -> Result<(), Box<dyn Error>> {
    let digest = [0x5a; 16];
    let probe = MstpProbe::new(
        mac(1)?,
        mac(2)?,
        mac(3)?,
        b"AUDIT-REGION",
        9,
        digest,
        19,
        7,
        NonZeroU16::new(4).ok_or("zero port")?,
        NonZeroU8::new(20).ok_or("zero hops")?,
        NonZeroU8::new(3).ok_or("zero sends")?,
        limits()?,
    )?;
    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.destination, [1, 0x80, 0xc2, 0, 0, 0]);
    assert_eq!(ethernet.field, l2_core::FrameField::Length(105));
    let bpdu = ethernet.payload.get(3..).ok_or("missing BPDU")?;
    assert_eq!(bpdu.get(..5), Some([0, 0, 3, 2, 0].as_slice()));
    assert_eq!(bpdu.get(36..38), Some(64_u16.to_be_bytes().as_slice()));
    assert_eq!(bpdu.get(38), Some(&0));
    assert_eq!(bpdu.get(39..51), Some(b"AUDIT-REGION".as_slice()));
    assert!(
        bpdu.get(51..71)
            .ok_or("missing region padding")?
            .iter()
            .all(|byte| *byte == 0)
    );
    assert_eq!(bpdu.get(71..73), Some(9_u16.to_be_bytes().as_slice()));
    assert_eq!(bpdu.get(73..89), Some(digest.as_slice()));
    assert_eq!(bpdu.get(89..93), Some(7_u32.to_be_bytes().as_slice()));
    assert_eq!(bpdu.get(101), Some(&20));

    let peer = MstpProbe::new(
        mac(4)?,
        mac(2)?,
        mac(3)?,
        b"AUDIT-REGION",
        9,
        digest,
        19,
        7,
        NonZeroU16::new(5).ok_or("zero port")?,
        NonZeroU8::new(20).ok_or("zero hops")?,
        NonZeroU8::MIN,
        limits()?,
    )?;
    let event = support::captured(
        peer.frame().to_vec(),
        Some(support::identity()?),
        u32::try_from(peer.frame().len())?,
    )?;
    let mut link = support::Link::new(vec![l2_active::ReceiveEvent::Frame(event)], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), 3);
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.unmatched_packets(), 0);
    Ok(())
}

#[test]
fn mstp_rejects_unbounded_or_ambiguous_profiles() -> Result<(), Box<dyn Error>> {
    assert!(matches!(
        MstpProbe::new(
            mac(1)?,
            mac(2)?,
            mac(3)?,
            b"REGION",
            0,
            [0; 16],
            0,
            0,
            NonZeroU16::MIN,
            NonZeroU8::MIN,
            NonZeroU8::new(9).ok_or("zero")?,
            limits()?,
        ),
        Err(ExtendedStpError::InvalidSendCount)
    ));
    assert!(matches!(
        MstpProbe::new(
            mac(1)?,
            mac(1)?,
            mac(3)?,
            b"REGION",
            0,
            [0; 16],
            0,
            0,
            NonZeroU16::MIN,
            NonZeroU8::MIN,
            NonZeroU8::MIN,
            limits()?,
        ),
        Err(ExtendedStpError::AmbiguousIdentity)
    ));
    Ok(())
}

#[test]
fn pvst_encodes_vlan_extended_ids_origin_tlvs_and_sequence() -> Result<(), Box<dyn Error>> {
    let probe = PvstProbe::new(mac(1)?, mac(2)?, &[10, 20, 30], limits()?)?;
    assert_eq!(probe.frames().len(), 3);
    for (frame, vlan) in probe.frames().iter().zip([10_u16, 20, 30]) {
        let ethernet = l2_core::decode(frame)?;
        assert_eq!(ethernet.destination, [1, 0, 0x0c, 0xcc, 0xcc, 0xcd]);
        assert_eq!(ethernet.field, l2_core::FrameField::Length(49));
        assert_eq!(
            ethernet.payload.get(..8),
            Some([0xaa, 0xaa, 3, 0, 0, 0x0c, 1, 0x0b].as_slice())
        );
        let bpdu = ethernet.payload.get(8..43).ok_or("missing BPDU")?;
        let decoded = l2_codecs::decode_stp(bpdu)?;
        assert_eq!(
            decoded
                .root
                .ok_or("missing root")?
                .wire_priority_and_extension(),
            vlan
        );
        assert_eq!(
            decoded
                .bridge
                .ok_or("missing bridge")?
                .wire_priority_and_extension(),
            vlan
        );
        assert_eq!(
            ethernet.payload.get(43..49),
            Some(
                {
                    let [high, low] = vlan.to_be_bytes();
                    [0, 0, 0, 2, high, low]
                }
                .as_slice()
            )
        );
    }

    let peer = PvstProbe::new(mac(4)?, mac(2)?, &[20], limits()?)?;
    let peer_frame = peer.frames().first().ok_or("missing peer frame")?;
    let event = support::captured(
        peer_frame.clone(),
        Some(support::identity()?),
        u32::try_from(peer_frame.len())?,
    )?;
    let mut link = support::Link::new(vec![l2_active::ReceiveEvent::Frame(event)], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.observations().len(), 1);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing PVST observation")?
            .vlan(),
        20
    );
    Ok(())
}

#[test]
fn pvst_rejects_reserved_duplicate_or_oversized_matrices() -> Result<(), Box<dyn Error>> {
    for vlans in [vec![], vec![0], vec![4095], vec![7, 7], (1..=9).collect()] {
        assert!(matches!(
            PvstProbe::new(mac(1)?, mac(2)?, &vlans, limits()?),
            Err(ExtendedStpError::InvalidVlanMatrix)
        ));
    }
    Ok(())
}

#[test]
fn mstp_validates_region_port_and_schedule_bounds() -> Result<(), Box<dyn Error>> {
    let one_u8 = NonZeroU8::MIN;
    let one_u16 = NonZeroU16::MIN;
    let lim = limits()?;
    for bad_name in [&b""[..], &[b'A'; 33][..], &b"BAD\x01NAME"[..]] {
        assert!(matches!(
            MstpProbe::new(
                mac(1)?,
                mac(2)?,
                mac(3)?,
                bad_name,
                0,
                [0; 16],
                0,
                0,
                one_u16,
                one_u8,
                one_u8,
                lim
            ),
            Err(ExtendedStpError::InvalidRegionName)
        ));
    }
    assert!(matches!(
        MstpProbe::new(
            mac(1)?,
            mac(2)?,
            mac(3)?,
            b"REG",
            0,
            [0; 16],
            0,
            0,
            NonZeroU16::new(0x1000).ok_or("0x1000")?,
            one_u8,
            one_u8,
            lim,
        ),
        Err(ExtendedStpError::InvalidControlField)
    ));
    assert!(matches!(
        MstpProbe::new(
            mac(1)?,
            mac(2)?,
            mac(3)?,
            b"REG",
            0,
            [0; 16],
            0,
            0,
            one_u16,
            one_u8,
            NonZeroU8::new(3).ok_or("3")?,
            Limits::new(Duration::from_millis(200), 16, 4096)?,
        ),
        Err(ExtendedStpError::ScheduleExceedsTimeout)
    ));
    Ok(())
}

#[test]
fn mstp_rejects_mismatched_region_self_echo_and_invalid_v3_length() -> Result<(), Box<dyn Error>> {
    let one_u8 = NonZeroU8::MIN;
    let one_u16 = NonZeroU16::MIN;
    let lim = limits()?;
    let probe = MstpProbe::new(
        mac(1)?,
        mac(2)?,
        mac(3)?,
        b"REGION-A",
        5,
        [0xaa; 16],
        10,
        5,
        one_u16,
        one_u8,
        one_u8,
        lim,
    )?;
    assert!(!format!("{probe:?}").contains("digest"));

    let wrong_rev = MstpProbe::new(
        mac(4)?,
        mac(2)?,
        mac(3)?,
        b"REGION-A",
        6,
        [0xaa; 16],
        10,
        5,
        one_u16,
        one_u8,
        one_u8,
        lim,
    )?
    .frame()
    .to_vec();
    let mut bad_v3_len = MstpProbe::new(
        mac(4)?,
        mac(2)?,
        mac(3)?,
        b"REGION-A",
        5,
        [0xaa; 16],
        10,
        5,
        one_u16,
        one_u8,
        one_u8,
        lim,
    )?
    .frame()
    .to_vec();
    // Ethernet (14) + LLC (3) + v3_len offset (36..38) = 53..55
    bad_v3_len
        .get_mut(53..55)
        .ok_or("v3 len")?
        .copy_from_slice(&65_u16.to_be_bytes());

    let mut events = Vec::new();
    for frame in [probe.frame().to_vec(), wrong_rev, bad_v3_len] {
        let len = u32::try_from(frame.len())?;
        events.push(l2_active::ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?));
    }
    let mut link = support::Link::new(events, Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.unmatched_packets(), 3);
    Ok(())
}

#[test]
fn pvst_rejects_ambiguous_identity_mismatched_origin_tlv_and_checks_errors()
-> Result<(), Box<dyn Error>> {
    assert!(matches!(
        PvstProbe::new(mac(1)?, mac(1)?, &[10], limits()?),
        Err(ExtendedStpError::AmbiguousIdentity)
    ));
    assert!(matches!(
        PvstProbe::new(
            mac(1)?,
            mac(2)?,
            &[10, 20, 30],
            Limits::new(Duration::from_millis(200), 16, 4096)?,
        ),
        Err(ExtendedStpError::ScheduleExceedsTimeout)
    ));

    let probe = PvstProbe::new(mac(1)?, mac(2)?, &[10], limits()?)?;
    // Peer advertising VLAN 20 (outside matrix) and peer whose origin TLV disagrees with bridge ext
    let other_vlan = PvstProbe::new(mac(4)?, mac(2)?, &[20], limits()?)?
        .frames()
        .first()
        .ok_or("other vlan")?
        .clone();
    let mut bad_origin = PvstProbe::new(mac(4)?, mac(2)?, &[10], limits()?)?
        .frames()
        .first()
        .ok_or("base")?
        .clone();
    // Origin TLV VLAN is the last 2 bytes of payload: Ethernet (14) + SNAP (8) + BPDU (35) + hdr (4) = 61..63
    bad_origin
        .get_mut(61..63)
        .ok_or("origin vlan")?
        .copy_from_slice(&11_u16.to_be_bytes());
    let self_echo = probe.frames().first().ok_or("self")?.clone();

    let mut events = Vec::new();
    for frame in [self_echo, other_vlan, bad_origin] {
        let len = u32::try_from(frame.len())?;
        events.push(l2_active::ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?));
    }
    let mut link = support::Link::new(events, Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.unmatched_packets(), 3);

    for (error, needle) in [
        (ExtendedStpError::InvalidSendCount, "sends"),
        (ExtendedStpError::ScheduleExceedsTimeout, "timeout"),
        (ExtendedStpError::InvalidRegionName, "ASCII"),
        (ExtendedStpError::InvalidControlField, "nonzero"),
        (ExtendedStpError::AmbiguousIdentity, "distinct"),
        (ExtendedStpError::InvalidVlanMatrix, "VLANs"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    Ok(())
}
