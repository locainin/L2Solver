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
