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
