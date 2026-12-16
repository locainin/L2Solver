use std::{error::Error, num::NonZeroU8, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    lacp::{LacpParticipant, LacpProbe, LacpState},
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
const fn state() -> LacpState {
    LacpState::new(true, true, true, false, false, false, false, false)
}
fn participant(last: u8, port: u16) -> Result<LacpParticipant, Box<dyn Error>> {
    Ok(LacpParticipant::new(
        0x8000,
        mac(last)?,
        7,
        0x8000,
        port,
        state(),
    )?)
}
fn probe() -> Result<LacpProbe, Box<dyn Error>> {
    Ok(LacpProbe::new(
        mac(1)?,
        participant(1, 1)?,
        participant(2, 2)?,
        0,
        NonZeroU8::new(2).ok_or("zero")?,
        Duration::from_millis(100),
        limits()?,
    )?)
}

#[test]
fn encodes_exact_typed_lacpdu() -> Result<(), Box<dyn Error>> {
    let probe = probe()?;
    let frame = l2_core::decode(probe.frame())?;
    assert_eq!(frame.destination, [1, 0x80, 0xc2, 0, 0, 2]);
    assert_eq!(frame.source, mac(1)?.bytes());
    assert_eq!(frame.field, l2_core::FrameField::EtherType(0x8809));
    assert_eq!(frame.payload.len(), 110);
    assert_eq!(frame.payload.get(..4), Some([1, 1, 1, 20].as_slice()));
    assert_eq!(frame.payload.get(6..12), Some(mac(1)?.bytes().as_slice()));
    assert_eq!(frame.payload.get(22..24), Some([2, 20].as_slice()));
    assert_eq!(frame.payload.get(42..44), Some([3, 16].as_slice()));
    assert_eq!(frame.payload.get(44..46), Some([0, 0].as_slice()));
    assert_eq!(frame.payload.get(60..62), Some([0, 0].as_slice()));

    // Verify Collector_Max_Delay sits at payload bytes 44..46 per IEEE 802.1AX and l2-codecs
    let with_delay = LacpProbe::new(
        mac(1)?,
        participant(1, 1)?,
        participant(2, 2)?,
        0x0123,
        NonZeroU8::new(1).ok_or("zero")?,
        Duration::from_millis(100),
        limits()?,
    )?;
    let decoded = l2_core::decode(with_delay.frame())?;
    assert_eq!(decoded.payload.get(44..46), Some([0x01, 0x23].as_slice()));
    assert_eq!(decoded.payload.get(46..48), Some([0x00, 0x00].as_slice()));
    Ok(())
}

#[test]
fn sends_finite_sequence_and_correlates_peer() -> Result<(), Box<dyn Error>> {
    let local = probe()?;
    let peer = LacpProbe::new(
        mac(2)?,
        participant(2, 2)?,
        participant(1, 1)?,
        9,
        NonZeroU8::new(1).ok_or("zero")?,
        Duration::from_millis(100),
        limits()?,
    )?;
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
        .ok_or("missing LACP claim")?
        .claim();
    assert_eq!(claim.source_mac(), mac(2)?);
    assert_eq!(claim.actor().system(), mac(2)?);
    assert_eq!(claim.partner().system(), mac(1)?);
    assert_eq!(claim.collector_max_delay(), 9);
    Ok(())
}

#[test]
fn rejects_unbounded_or_identical_profiles() -> Result<(), Box<dyn Error>> {
    assert!(
        LacpProbe::new(
            mac(1)?,
            participant(1, 1)?,
            participant(1, 1)?,
            0,
            NonZeroU8::new(1).ok_or("zero")?,
            Duration::from_millis(100),
            limits()?
        )
        .is_err()
    );
    assert!(
        LacpProbe::new(
            mac(1)?,
            participant(1, 1)?,
            participant(2, 2)?,
            0,
            NonZeroU8::new(9).ok_or("zero")?,
            Duration::from_millis(100),
            limits()?
        )
        .is_err()
    );
    Ok(())
}
