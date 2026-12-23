use std::{error::Error, num::NonZeroU8, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    pagp::{PagpFlags, PagpLearnCapability, PagpParticipant, PagpProbe},
};
use l2_onpath::MacAddress;

#[path = "support/mod.rs"]
mod support;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_millis(450), 32, 65_536)?)
}

fn mac(last: u8) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

fn participant(last: u8, port: u32) -> Result<PagpParticipant, Box<dyn Error>> {
    Ok(PagpParticipant::new(
        mac(last)?,
        PagpLearnCapability::SourceBased,
        0x80,
        port,
        0x1122_3344,
        port + 100,
    )?)
}

fn probe(source: u8, local: u8, partner: u8) -> Result<PagpProbe, Box<dyn Error>> {
    Ok(PagpProbe::new(
        mac(source)?,
        PagpFlags::new(false, false, true),
        participant(local, u32::from(local))?,
        Some(participant(partner, u32::from(partner))?),
        1,
        NonZeroU8::new(2).ok_or("zero")?,
        Duration::from_millis(100),
        limits()?,
    )?)
}

#[test]
fn encodes_exact_info_pdu() -> Result<(), Box<dyn Error>> {
    let probe = probe(1, 1, 2)?;
    let frame = l2_core::decode(probe.frame())?;
    assert_eq!(frame.destination, [1, 0, 0x0c, 0xcc, 0xcc, 0xcc]);
    assert_eq!(frame.source, mac(1)?.bytes());
    assert_eq!(frame.field, l2_core::FrameField::Length(54));
    assert_eq!(
        frame.payload.get(..8),
        Some([0xaa, 0xaa, 3, 0, 0, 0x0c, 0x01, 0x04].as_slice())
    );
    let pagp = frame.payload.get(8..).ok_or("missing PAgP payload")?;
    assert_eq!(pagp.len(), 46);
    assert_eq!(pagp.get(..2), Some([1, 4].as_slice()));
    assert_eq!(pagp.get(2..8), Some(mac(1)?.bytes().as_slice()));
    assert_eq!(pagp.get(8..10), Some([1, 0x80].as_slice()));
    assert_eq!(pagp.get(10..14), Some(1_u32.to_be_bytes().as_slice()));
    assert_eq!(
        pagp.get(14..18),
        Some(0x1122_3344_u32.to_be_bytes().as_slice())
    );
    assert_eq!(pagp.get(22..28), Some(mac(2)?.bytes().as_slice()));
    assert_eq!(pagp.get(42..46), Some([0, 1, 0, 0].as_slice()));
    Ok(())
}

#[test]
fn sends_finite_sequence_and_correlates_peer() -> Result<(), Box<dyn Error>> {
    let local = probe(1, 1, 2)?;
    let peer = probe(2, 2, 1)?;
    let event = support::captured(
        peer.frame().to_vec(),
        Some(support::identity()?),
        u32::try_from(peer.frame().len())?,
    )?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(event), ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = local.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), 2);
    let claim = report
        .observations()
        .first()
        .ok_or("missing PAgP claim")?
        .claim();
    assert_eq!(claim.source_mac(), mac(2)?);
    assert_eq!(claim.local().device_id(), mac(2)?);
    assert_eq!(
        claim.partner().ok_or("missing partner")?.device_id(),
        mac(1)?
    );
    assert_eq!(claim.partner_count(), 1);
    Ok(())
}

#[test]
fn rejects_invalid_or_unbounded_profiles() -> Result<(), Box<dyn Error>> {
    assert!(
        PagpProbe::new(
            mac(1)?,
            PagpFlags::new(false, false, false),
            participant(1, 1)?,
            None,
            1,
            NonZeroU8::new(1).ok_or("zero")?,
            Duration::from_millis(100),
            limits()?,
        )
        .is_err()
    );
    assert!(
        PagpProbe::new(
            mac(1)?,
            PagpFlags::new(false, false, false),
            participant(1, 1)?,
            Some(participant(1, 1)?),
            1,
            NonZeroU8::new(1).ok_or("zero")?,
            Duration::from_millis(100),
            limits()?,
        )
        .is_err()
    );
    assert!(
        PagpProbe::new(
            mac(1)?,
            PagpFlags::new(false, false, false),
            participant(1, 1)?,
            Some(participant(2, 2)?),
            1,
            NonZeroU8::new(9).ok_or("zero")?,
            Duration::from_millis(100),
            limits()?,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_undefined_peer_flags() -> Result<(), Box<dyn Error>> {
    let local = probe(1, 1, 2)?;
    let mut peer = probe(2, 2, 1)?.frame().to_vec();
    // Ethernet (14) + SNAP (8) + version (1) precede the information flags.
    *peer.get_mut(23).ok_or("missing PAgP flags")? |= 0x80;
    let event = support::captured(
        peer,
        Some(support::identity()?),
        u32::try_from(local.frame().len())?,
    )?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(event), ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = local.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.unmatched_packets(), 1);
    Ok(())
}

#[test]
fn participant_partnerless_encoding_and_error_bounds() -> Result<(), Box<dyn Error>> {
    use l2_active::pagp::PagpError;

    for (prio, port_if, grp_if) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
        assert!(matches!(
            PagpParticipant::new(
                mac(1)?,
                PagpLearnCapability::Arbitrary,
                prio,
                port_if,
                0,
                grp_if
            ),
            Err(PagpError::InvalidParticipant)
        ));
    }
    assert!(matches!(
        PagpProbe::new(
            mac(1)?,
            PagpFlags::new(true, true, false),
            participant(1, 1)?,
            Some(participant(2, 2)?),
            0,
            NonZeroU8::MIN,
            Duration::from_millis(100),
            limits()?,
        ),
        Err(PagpError::InvalidParticipant)
    ));

    let partnerless = PagpProbe::new(
        mac(1)?,
        PagpFlags::new(true, true, false),
        PagpParticipant::new(mac(1)?, PagpLearnCapability::Arbitrary, 0x40, 1, 0, 10)?,
        None,
        0,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    let eth = l2_core::decode(partnerless.frame())?;
    let pagp = eth.payload.get(8..).ok_or("missing PAgP payload")?;
    assert_eq!(pagp.get(1).copied(), Some(0x03));
    assert_eq!(pagp.get(8).copied(), Some(2));
    assert_eq!(pagp.get(22..44), Some([0_u8; 22].as_slice()));

    for bad_interval in [
        Duration::from_millis(99),
        Duration::from_millis(1001),
        Duration::from_nanos(100_000_001),
    ] {
        assert!(matches!(
            PagpProbe::new(
                mac(1)?,
                PagpFlags::new(false, false, false),
                participant(1, 1)?,
                None,
                0,
                NonZeroU8::MIN,
                bad_interval,
                limits()?,
            ),
            Err(PagpError::InvalidInterval)
        ));
    }
    assert!(matches!(
        PagpProbe::new(
            mac(1)?,
            PagpFlags::new(false, false, false),
            participant(1, 1)?,
            None,
            0,
            NonZeroU8::new(5).ok_or("five")?,
            Duration::from_millis(200),
            limits()?,
        ),
        Err(PagpError::InvalidSchedule)
    ));
    Ok(())
}

#[test]
fn pagp_error_display_covers_all_variants() {
    use l2_active::pagp::PagpError;

    for (error, needle) in [
        (PagpError::IdenticalParticipants, "distinct"),
        (PagpError::InvalidParticipant, "invalid"),
        (PagpError::InvalidInterval, "milliseconds"),
        (PagpError::InvalidSchedule, "budget"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
}

fn pagp_frame_with_tlvs(
    base_frame: &[u8],
    tlv_count: u16,
    tlv_bytes: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let decoded = l2_core::decode(base_frame)?;
    let mut payload = decoded.payload.to_vec();
    // PAgP TLV count is the final 2 bytes of the 46-byte info header (offset 8 + 44 = 52)
    payload
        .get_mut(52..54)
        .ok_or("missing tlv count")?
        .copy_from_slice(&tlv_count.to_be_bytes());
    payload.extend_from_slice(tlv_bytes);
    let ethernet = l2_core::EthernetFrame {
        destination: decoded.destination,
        source: decoded.source,
        vlan_tags: Vec::new(),
        field: l2_core::FrameField::Length(u16::try_from(payload.len())?),
        payload: &payload,
        padding: &[],
    };
    let mut wire = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut wire)?;
    Ok(wire)
}

#[test]
fn decoder_validates_tlvs_partner_correlation_and_rejects_malformed_extensions()
-> Result<(), Box<dyn Error>> {
    let local = PagpProbe::new(
        mac(1)?,
        PagpFlags::new(false, false, true),
        participant(1, 1)?,
        Some(participant(2, 2)?),
        1,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    let peer = probe(2, 2, 1)?;

    // Valid frame carrying all four maintained TLV kinds (1=name, 2=port, 3=6-byte MAC, 4=opaque)
    let mut valid_tlvs = Vec::new();
    valid_tlvs.extend_from_slice(&[0, 1, 0, 8, b'S', b'W', b'0', b'1']);
    valid_tlvs.extend_from_slice(&[0, 2, 0, 9, b'G', b'i', b'0', b'/', b'1']);
    valid_tlvs.extend_from_slice(&[0, 3, 0, 10, 2, 0, 0, 0, 0, 2]);
    valid_tlvs.extend_from_slice(&[0, 4, 0, 6, 0xaa, 0xbb]);
    let with_valid_tlvs = pagp_frame_with_tlvs(peer.frame(), 4, &valid_tlvs)?;

    // Invalid cases:
    // 1. Self-echo
    let self_echo = local.frame().to_vec();
    // 2. Peer references a different partner device (mac(3) instead of mac(1))
    let wrong_partner = probe(2, 2, 3)?.frame().to_vec();
    // 3. Invalid learn capability byte (3)
    let mut bad_learn = peer.frame().to_vec();
    *bad_learn.get_mut(30).ok_or("learn cap")? = 3;
    // 4. Unknown TLV kind (5)
    let bad_kind = pagp_frame_with_tlvs(peer.frame(), 1, &[0, 5, 0, 4])?;
    // 5. Non-printable ASCII in TLV kind 1
    let bad_ascii = pagp_frame_with_tlvs(peer.frame(), 1, &[0, 1, 0, 6, 0x01, 0x02])?;
    // 6. Kind 3 with wrong length (5 instead of 6 value bytes -> total 9)
    let bad_kind3 = pagp_frame_with_tlvs(peer.frame(), 1, &[0, 3, 0, 9, 1, 2, 3, 4, 5])?;
    // 7. Trailing unconsumed bytes after declared TLV count
    let trailing = pagp_frame_with_tlvs(peer.frame(), 0, &[0, 4, 0, 4])?;
    // 8. Too many TLVs (17 > MAX_TLVS=16)
    let mut seventeen = Vec::new();
    for _ in 0..17 {
        seventeen.extend_from_slice(&[0, 4, 0, 4]);
    }
    let too_many_tlvs = pagp_frame_with_tlvs(peer.frame(), 17, &seventeen)?;

    let to_event = |frame: Vec<u8>| -> Result<ReceiveEvent, Box<dyn Error>> {
        let len = u32::try_from(frame.len())?;
        Ok(ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?))
    };

    let mut link = support::Link::new(
        vec![
            to_event(self_echo)?,
            to_event(wrong_partner)?,
            to_event(bad_learn)?,
            to_event(bad_kind)?,
            to_event(bad_ascii)?,
            to_event(bad_kind3)?,
            to_event(trailing)?,
            to_event(too_many_tlvs)?,
            to_event(with_valid_tlvs)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = local.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.unmatched_packets(), 8);
    Ok(())
}
