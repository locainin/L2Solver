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

#[test]
fn profile_validates_protocol_and_send_intervals_and_text_bounds() -> Result<(), Box<dyn Error>> {
    use l2_active::udld::UdldError;

    assert!(matches!(
        UdldIdentity::new(&[b'A'; 65], b"Gi0/1"),
        Err(UdldError::InvalidIdentity)
    ));
    let local = identity(b"LOCAL", b"Gi0/1")?;
    let one_u8 = NonZeroU8::MIN;
    let one_u32 = NonZeroU32::MIN;
    let flags = UdldFlags::new(false, false);

    assert!(matches!(
        UdldProbe::new(
            mac(1)?,
            UdldOpcode::Echo,
            flags,
            local.clone(),
            b"",
            None,
            one_u8,
            None,
            one_u32,
            one_u8,
            Duration::from_millis(100),
            limits()?
        ),
        Err(UdldError::InvalidIdentity)
    ));
    let over = NonZeroU8::new(91).ok_or("91")?;
    for (msg_int, timeout_int) in [(over, None), (one_u8, Some(over))] {
        assert!(matches!(
            UdldProbe::new(
                mac(1)?,
                UdldOpcode::Probe,
                flags,
                local.clone(),
                b"S1",
                None,
                msg_int,
                timeout_int,
                one_u32,
                one_u8,
                Duration::from_millis(100),
                limits()?
            ),
            Err(UdldError::InvalidProtocolInterval)
        ));
    }
    for bad_interval in [
        Duration::from_millis(99),
        Duration::from_millis(1001),
        Duration::from_nanos(100_000_001),
    ] {
        assert!(matches!(
            UdldProbe::new(
                mac(1)?,
                UdldOpcode::Probe,
                flags,
                local.clone(),
                b"S1",
                None,
                one_u8,
                None,
                one_u32,
                one_u8,
                bad_interval,
                limits()?
            ),
            Err(UdldError::InvalidSendInterval)
        ));
    }
    Ok(())
}

#[test]
fn profile_rejects_sequence_overflow_and_timeout_schedules_with_clear_errors()
-> Result<(), Box<dyn Error>> {
    use l2_active::udld::UdldError;

    let local = identity(b"LOCAL", b"Gi0/1")?;
    let one_u8 = NonZeroU8::MIN;
    let flags = UdldFlags::new(false, false);

    assert!(matches!(
        UdldProbe::new(
            mac(1)?,
            UdldOpcode::Probe,
            flags,
            local.clone(),
            b"S1",
            None,
            one_u8,
            None,
            NonZeroU32::MAX,
            NonZeroU8::new(2).ok_or("two")?,
            Duration::from_millis(100),
            limits()?,
        ),
        Err(UdldError::InvalidSchedule)
    ));
    assert!(matches!(
        UdldProbe::new(
            mac(1)?,
            UdldOpcode::Probe,
            flags,
            local,
            b"S1",
            None,
            one_u8,
            None,
            NonZeroU32::MIN,
            NonZeroU8::new(5).ok_or("five")?,
            Duration::from_millis(200),
            limits()?,
        ),
        Err(UdldError::InvalidSchedule)
    ));
    for (error, needle) in [
        (UdldError::InvalidIdentity, "ASCII"),
        (UdldError::IdenticalIdentity, "differ"),
        (UdldError::InvalidProtocolInterval, "90"),
        (UdldError::InvalidSendInterval, "milliseconds"),
        (UdldError::InvalidSchedule, "budget"),
        (UdldError::LengthOverflow, "length"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    Ok(())
}

fn udld_checksum(pdu: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let (chunks, remainder) = pdu.as_chunks::<2>();
    for &[high, low] in chunks {
        sum = sum.saturating_add(u32::from(u16::from_be_bytes([high, low])));
    }
    if let Some(byte) = remainder.first() {
        sum = sum.saturating_add(u32::from(*byte));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

fn wrap_udld_pdu(source: [u8; 6], mut pdu: Vec<u8>) -> Result<Vec<u8>, Box<dyn Error>> {
    pdu.get_mut(2..4)
        .ok_or("missing checksum field")?
        .copy_from_slice(&[0, 0]);
    let sum = udld_checksum(&pdu);
    pdu.get_mut(2..4)
        .ok_or("missing checksum field")?
        .copy_from_slice(&sum.to_be_bytes());
    let mut payload = vec![0xaa, 0xaa, 3, 0, 0, 0x0c, 0x01, 0x11];
    payload.extend_from_slice(&pdu);
    let pad_len = 46_usize.saturating_sub(payload.len());
    let padding = vec![0_u8; pad_len];
    let eth = l2_core::EthernetFrame {
        destination: [1, 0, 0x0c, 0xcc, 0xcc, 0xcc],
        source,
        vlan_tags: Vec::new(),
        field: l2_core::FrameField::Length(u16::try_from(payload.len())?),
        payload: &payload,
        padding: &padding,
    };
    let mut wire = vec![0_u8; l2_core::encoded_len(&eth)?];
    l2_core::encode(&eth, &mut wire)?;
    Ok(wire)
}

fn malformed_udld_candidates(
    local: &UdldProbe,
    peer_id: &UdldIdentity,
    base_pdu: &[u8],
) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let no_echo = probe(2, peer_id.clone(), None, UdldFlags::new(false, false), 1)?
        .frame()
        .to_vec();
    let wrong_echo = probe(
        2,
        peer_id.clone(),
        Some(identity(b"OTHER", b"Gi0/9")?),
        UdldFlags::new(false, false),
        1,
    )?
    .frame()
    .to_vec();
    let mut bad_flags_pdu = base_pdu.to_vec();
    *bad_flags_pdu.get_mut(1).ok_or("flags")? = 0x04;
    let bad_flags = wrap_udld_pdu(mac(2)?.bytes(), bad_flags_pdu)?;

    let mut dup_tlv_pdu = base_pdu.to_vec();
    dup_tlv_pdu.extend_from_slice(&[0, 1, 0, 6, b'A', b'B']);
    let dup_tlv = wrap_udld_pdu(mac(2)?.bytes(), dup_tlv_pdu)?;

    let mut two_echo_pdu = vec![0x22, 0x00, 0x00, 0x00];
    two_echo_pdu.extend_from_slice(&[0, 1, 0, 6, b'P', b'1', 0, 2, 0, 6, b'P', b'2']);
    two_echo_pdu.extend_from_slice(&[0, 3, 0, 24, 0, 0, 0, 2]);
    two_echo_pdu.extend_from_slice(&[0, 1, b'A', 0, 1, b'B', 0, 1, b'C', 0, 1, b'D']);
    two_echo_pdu.extend_from_slice(&[0, 4, 0, 5, 7, 0, 6, 0, 6, b'S', b'1']);
    let two_echo = wrap_udld_pdu(mac(2)?.bytes(), two_echo_pdu)?;

    Ok(vec![
        local.frame().to_vec(),
        no_echo,
        wrong_echo,
        bad_flags,
        dup_tlv,
        two_echo,
    ])
}

#[test]
fn odd_length_checksum_unknown_tlv_and_strict_correlation_rules() -> Result<(), Box<dyn Error>> {
    // Odd-length device name ("SW1") exercises RFC 5171 low-order odd-byte checksum path
    let local_id = identity(b"LOCAL-1", b"Gi0/1")?;
    let peer_id = identity(b"PEER-2", b"Gi0/2")?;
    let local = probe(1, local_id.clone(), None, UdldFlags::new(false, false), 1)?;

    let odd_peer = UdldProbe::new(
        mac(2)?,
        UdldOpcode::Echo,
        UdldFlags::new(true, false),
        peer_id.clone(),
        b"SW1",
        Some(local_id),
        NonZeroU8::new(15).ok_or("15")?,
        None,
        NonZeroU32::new(7).ok_or("7")?,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    let eth = l2_core::decode(odd_peer.frame())?;
    let base_pdu = eth.payload.get(8..).ok_or("missing base PDU")?;
    assert_eq!(base_pdu.len() % 2, 1);
    let mut with_unknown_tlv = base_pdu.to_vec();
    with_unknown_tlv.extend_from_slice(&[0, 9, 0, 5, 0x42]);
    let accepted_unknown = wrap_udld_pdu(mac(2)?.bytes(), with_unknown_tlv)?;

    let mut frames = malformed_udld_candidates(&local, &peer_id, base_pdu)?;
    frames.push(odd_peer.frame().to_vec());
    frames.push(accepted_unknown);
    let mut events = Vec::new();
    for frame in frames {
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
    assert_eq!(report.observations().len(), 2);
    assert_eq!(report.unmatched_packets(), 6);
    let first = report
        .observations()
        .first()
        .ok_or("missing first")?
        .claim();
    assert_eq!(first.opcode(), UdldOpcode::Echo);
    assert_eq!(first.timeout_interval(), None);
    assert_eq!(first.device_name(), b"SW1");
    Ok(())
}
