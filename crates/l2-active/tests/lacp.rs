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

#[test]
fn participant_and_state_bit_mapping_bounds() -> Result<(), Box<dyn Error>> {
    use l2_active::lacp::LacpError;

    for (sys_prio, key, port_prio, port) in [(0, 7, 1, 1), (1, 0, 1, 1), (1, 7, 0, 1), (1, 7, 1, 0)]
    {
        assert!(matches!(
            LacpParticipant::new(sys_prio, mac(1)?, key, port_prio, port, state()),
            Err(LacpError::InvalidParticipant)
        ));
    }

    let cases = [
        (
            LacpState::new(true, false, false, false, false, false, false, false),
            0x01,
        ),
        (
            LacpState::new(false, true, false, false, false, false, false, false),
            0x02,
        ),
        (
            LacpState::new(false, false, true, false, false, false, false, false),
            0x04,
        ),
        (
            LacpState::new(false, false, false, true, false, false, false, false),
            0x08,
        ),
        (
            LacpState::new(false, false, false, false, true, false, false, false),
            0x10,
        ),
        (
            LacpState::new(false, false, false, false, false, true, false, false),
            0x20,
        ),
        (
            LacpState::new(false, false, false, false, false, false, true, false),
            0x40,
        ),
        (
            LacpState::new(false, false, false, false, false, false, false, true),
            0x80,
        ),
    ];
    for (flag, expected) in cases {
        assert_eq!(flag.raw(), expected);
    }
    Ok(())
}

#[test]
fn interval_schedule_and_error_display_bounds() -> Result<(), Box<dyn Error>> {
    use l2_active::lacp::LacpError;

    let one = NonZeroU8::MIN;
    for bad_interval in [
        Duration::from_millis(99),
        Duration::from_millis(1001),
        Duration::from_nanos(100_000_001),
    ] {
        assert!(matches!(
            LacpProbe::new(
                mac(1)?,
                participant(1, 1)?,
                participant(2, 2)?,
                0,
                one,
                bad_interval,
                limits()?
            ),
            Err(LacpError::InvalidInterval)
        ));
    }
    assert!(matches!(
        LacpProbe::new(
            mac(1)?,
            participant(1, 1)?,
            participant(2, 2)?,
            0,
            NonZeroU8::new(4).ok_or("four")?,
            Duration::from_millis(200),
            limits()?,
        ),
        Err(LacpError::InvalidSchedule)
    ));
    for (error, needle) in [
        (LacpError::IdenticalParticipants, "distinct"),
        (LacpError::InvalidParticipant, "nonzero"),
        (LacpError::InvalidInterval, "milliseconds"),
        (LacpError::InvalidSchedule, "budget"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    let encode_err = LacpError::Encode(l2_core::EncodeError::BufferTooShort {
        needed: 124,
        available: 10,
    });
    assert!(encode_err.to_string().contains("LACPDU"));
    assert!(encode_err.source().is_some());
    Ok(())
}

#[test]
fn decode_rejects_self_echo_malformed_tlvs_and_nonzero_reserved_bytes() -> Result<(), Box<dyn Error>>
{
    let local = LacpProbe::new(
        mac(1)?,
        participant(1, 1)?,
        participant(2, 2)?,
        0,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    let peer = LacpProbe::new(
        mac(2)?,
        participant(2, 2)?,
        participant(1, 1)?,
        0,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    let base = peer.frame().to_vec();

    // Self-echo
    let self_echo = local.frame().to_vec();
    // Truncated payload
    let mut short = base.clone();
    short.pop();
    // Wrong version
    let mut bad_version = base.clone();
    *bad_version.get_mut(15).ok_or("version")? = 2;
    // Nonzero actor reserved byte (payload offset 19 -> frame offset 33)
    let mut actor_rsv = base.clone();
    *actor_rsv.get_mut(33).ok_or("actor reserved")? = 1;
    // Wrong partner TLV length (payload offset 23 -> frame offset 37)
    let mut partner_len = base.clone();
    *partner_len.get_mut(37).ok_or("partner len")? = 19;
    // Nonzero collector reserved / terminator tail (payload offset 46 -> frame offset 60)
    let mut tail_rsv = base.clone();
    *tail_rsv.get_mut(60).ok_or("tail reserved")? = 1;
    // Zero actor port (payload offset 16..18 -> frame offset 30..32)
    let mut zero_port = base;
    zero_port
        .get_mut(30..32)
        .ok_or("actor port")?
        .copy_from_slice(&[0, 0]);

    let mut events = Vec::new();
    for frame in [
        self_echo,
        short,
        bad_version,
        actor_rsv,
        partner_len,
        tail_rsv,
        zero_port,
    ] {
        let len = u32::try_from(frame.len())?;
        events.push(ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?));
    }
    events.push(ReceiveEvent::TimedOut);

    let mut link = support::Link::new(events, Some(0))?;
    let report = local.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.unmatched_packets(), 7);
    Ok(())
}
