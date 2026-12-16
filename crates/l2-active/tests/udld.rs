use std::{
    error::Error,
    num::{NonZeroU8, NonZeroU32},
    sync::atomic::AtomicBool,
    time::Duration,
};

use l2_active::{
    Limits, ReceiveEvent,
    udld::{UdldFlags, UdldIdentity, UdldOpcode, UdldProbe},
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

fn identity(device: &[u8], port: &[u8]) -> Result<UdldIdentity, Box<dyn Error>> {
    Ok(UdldIdentity::new(device, port)?)
}

fn probe(
    source: u8,
    local: UdldIdentity,
    echo: Option<UdldIdentity>,
    flags: UdldFlags,
    sends: u8,
) -> Result<UdldProbe, Box<dyn Error>> {
    Ok(UdldProbe::new(
        mac(source)?,
        UdldOpcode::Probe,
        flags,
        local,
        b"S1",
        echo,
        NonZeroU8::new(7).ok_or("zero message interval")?,
        Some(NonZeroU8::new(5).ok_or("zero timeout interval")?),
        NonZeroU32::new(1).ok_or("zero sequence")?,
        NonZeroU8::new(sends).ok_or("zero sends")?,
        Duration::from_millis(100),
        limits()?,
    )?)
}

#[test]
fn encodes_rfc5171_probe_and_checksum() -> Result<(), Box<dyn Error>> {
    let local = identity(b"FOC1031Z7JG", b"Gi0/1")?;
    let probe = probe(1, local, None, UdldFlags::new(true, true), 1)?;
    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.destination, [1, 0, 0x0c, 0xcc, 0xcc, 0xcc]);
    assert_eq!(ethernet.source, mac(1)?.bytes());
    assert_eq!(ethernet.field, l2_core::FrameField::Length(68));
    assert_eq!(
        ethernet.payload.get(..8),
        Some([0xaa, 0xaa, 3, 0, 0, 0x0c, 0x01, 0x11].as_slice())
    );
    let udld = ethernet.payload.get(8..).ok_or("missing UDLD PDU")?;
    assert_eq!(udld.len(), 60);
    assert_eq!(udld.get(..4), Some([0x21, 0x03, 0x6d, 0x85].as_slice()));
    assert_eq!(udld.get(4..8), Some([0, 1, 0, 15].as_slice()));
    assert_eq!(udld.get(8..19), Some(b"FOC1031Z7JG".as_slice()));
    assert_eq!(udld.get(19..23), Some([0, 2, 0, 9].as_slice()));
    assert_eq!(udld.get(23..28), Some(b"Gi0/1".as_slice()));
    assert_eq!(udld.get(28..36), Some([0, 3, 0, 8, 0, 0, 0, 0].as_slice()));
    Ok(())
}

#[test]
fn sends_sequence_and_correlates_exact_echo() -> Result<(), Box<dyn Error>> {
    let local_id = identity(b"LOCAL-DEVICE", b"Gi0/1")?;
    let peer_id = identity(b"PEER-DEVICE", b"Gi0/2")?;
    let local = probe(1, local_id.clone(), None, UdldFlags::new(false, false), 2)?;
    let peer = probe(
        2,
        peer_id.clone(),
        Some(local_id.clone()),
        UdldFlags::new(false, false),
        1,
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
    let [first, second] = link.sent.as_slice() else {
        return Err("expected two sent UDLD frames".into());
    };
    assert_ne!(first, second);
    assert_eq!(local.expected_frame(0), Some(first.as_slice()));
    assert_eq!(local.expected_frame(1), Some(second.as_slice()));
    let claim = report
        .observations()
        .first()
        .ok_or("missing correlated UDLD peer")?
        .claim();
    assert_eq!(claim.source_mac(), mac(2)?);
    assert_eq!(claim.identity(), &peer_id);
    assert_eq!(claim.echo_identity(), Some(&local_id));
    assert_eq!(claim.sequence().map(NonZeroU32::get), Some(1));
    Ok(())
}

#[test]
fn rejects_unbounded_and_ambiguous_profiles() -> Result<(), Box<dyn Error>> {
    assert!(UdldIdentity::new(&[], b"Gi0/1").is_err());
    assert!(UdldIdentity::new(b"device", &[0xff]).is_err());
    let local = identity(b"LOCAL", b"Gi0/1")?;
    assert!(
        probe(
            1,
            local.clone(),
            Some(local),
            UdldFlags::new(false, false),
            1,
        )
        .is_err()
    );
    assert!(
        probe(
            1,
            identity(b"LOCAL", b"Gi0/1")?,
            None,
            UdldFlags::new(false, false),
            9,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_checksum_corruption_as_unmatched() -> Result<(), Box<dyn Error>> {
    let local_id = identity(b"LOCAL-DEVICE", b"Gi0/1")?;
    let peer_id = identity(b"PEER-DEVICE", b"Gi0/2")?;
    let local = probe(1, local_id.clone(), None, UdldFlags::new(false, false), 1)?;
    let mut corrupted = probe(2, peer_id, Some(local_id), UdldFlags::new(false, false), 1)?
        .frame()
        .to_vec();
    let last = corrupted.last_mut().ok_or("missing UDLD frame byte")?;
    *last ^= 1;
    let corrupted_len = u32::try_from(corrupted.len())?;
    let event = support::captured(corrupted, Some(support::identity()?), corrupted_len)?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(event), ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = local.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.unmatched_packets(), 1);
    Ok(())
}
